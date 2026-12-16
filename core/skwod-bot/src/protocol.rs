//! The JSON-lines protocol between `skwod-bot` and the bot's own program (docs/BOTS.md
//! "The `skwod-bot` program"), and every check `skwod-bot` makes on what the program asks.
//!
//! One JSON object per line, UTF-8, at most [`MAX_LINE`] bytes. The program never receives key
//! material: events carry ids, names and plaintext only. A file in a message reaches it as
//! metadata (`attachment`); its bytes only through `download`, which `skwod-bot` carries out
//! (`attach.rs`). Raw bodies (with file keys) only when the maker runs `--attachment-keys`.
//!
//! Events (skwod-bot → program): `ready`, `message`, `message_edit`, `message_delete`,
//! `reaction`, `command`, `press`, `channel_added`, `channel_removed`, `channel_renamed`, `error`.
//! Requests (program → skwod-bot), each with the program's own `id`, answered by
//! `{"type":"ok","id":…}` or `{"type":"error","id":…,"error":…}`: `send`, `edit`, `delete`,
//! `react`, `unreact`, `register_commands`, `set_status`, `upload`, `download`.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use skwod_core::cards::program_text;

/// Longest line either side may write.
pub const MAX_LINE: usize = 256 * 1024;
/// Longest message text (the core's own limit, `skwod_sync::engine::MAX_TEXT`).
pub const MAX_TEXT: usize = 150 * 1024;
/// Longest caption of a file.
pub const MAX_CAPTION: usize = 8 * 1024;
/// Presses of one person that reach the program: at most this many in [`PER_CHANNEL_WINDOW`].
pub const PRESSES: usize = 5;
/// Longest emoji / reaction marker.
pub const MAX_EMOJI: usize = 64;
/// Commands a bot may register, and their limits.
pub const MAX_COMMANDS: usize = 50;
pub const MAX_COMMAND_NAME: usize = 32;
pub const MAX_COMMAND_DESCRIPTION: usize = 100;
/// Rate limits (the host enforces its own on top): per channel 5 messages in 5 seconds, 60 a
/// minute overall.
pub const PER_CHANNEL: usize = 5;
pub const PER_CHANNEL_WINDOW: Duration = Duration::from_secs(5);
pub const OVERALL: usize = 60;
pub const OVERALL_WINDOW: Duration = Duration::from_secs(60);
/// Downloads a program may ask for: at most this many in [`OVERALL_WINDOW`].
pub const DOWNLOADS: usize = 30;
/// A program refused this many times within a minute is flooding: it is paused, then stopped.
pub const FLOOD_REFUSALS: usize = 30;

/// Server permission bits (`skwod_crypto::bot`).
pub const P_SEND: u32 = 64;
pub const P_ATTACH: u32 = 256;
pub const P_REACT: u32 = 512;

/// A request from the bot's program.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Send {
        id: Value,
        channel: String,
        #[serde(default)]
        text: String,
        reply_to: Option<String>,
        thread: Option<String>,
        /// Cards and rows of buttons and menus (`rich.rs`).
        cards: Option<Value>,
        rows: Option<Value>,
    },
    Edit {
        id: Value,
        channel: String,
        message_id: String,
        #[serde(default)]
        text: String,
        cards: Option<Value>,
        rows: Option<Value>,
    },
    Delete { id: Value, channel: String, message_id: String },
    React { id: Value, channel: String, message_id: String, emoji: String },
    Unreact { id: Value, channel: String, message_id: String, emoji: String },
    RegisterCommands { id: Value, commands: Vec<Command> },
    SetStatus { id: Value, status: String },
    Upload { id: Value, channel: String, path: String, caption: Option<String>, reply_to: Option<String> },
    /// Fetch, verify and decrypt the file of message `message_id` (one the bot saw arrive in
    /// `channel`) into `to`: a directory (the file's own name is used) or a new file's path.
    Download { id: Value, channel: String, message_id: String, to: String },
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct Command {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

impl Request {
    pub fn id(&self) -> &Value {
        match self {
            Request::Send { id, .. }
            | Request::Edit { id, .. }
            | Request::Delete { id, .. }
            | Request::React { id, .. }
            | Request::Unreact { id, .. }
            | Request::RegisterCommands { id, .. }
            | Request::SetStatus { id, .. }
            | Request::Upload { id, .. }
            | Request::Download { id, .. } => id,
        }
    }
}

pub fn ok(id: &Value) -> Value {
    json!({ "type": "ok", "id": id })
}

pub fn ok_with(id: &Value, extra: Value) -> Value {
    let mut v = ok(id);
    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, x) in e {
            o.insert(k.clone(), x.clone());
        }
    }
    v
}

pub fn error(id: &Value, why: &str) -> Value {
    json!({ "type": "error", "id": id, "error": why })
}

/// Parse one line from the program. `Err` carries the answer to write back (the line's `id` if
/// one could be read).
pub fn parse_line(line: &str) -> Result<Request, Value> {
    if line.len() > MAX_LINE {
        return Err(error(&Value::Null, "line too long"));
    }
    let v: Value = serde_json::from_str(line).map_err(|_| error(&Value::Null, "not a JSON object"))?;
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    if !matches!(id, Value::String(_) | Value::Number(_)) {
        return Err(error(&Value::Null, "every request needs an id (a string or a number)"));
    }
    let mut req = serde_json::from_value::<Request>(v).map_err(|_| error(&id, "unknown request or missing fields"))?;
    // Here, so no request reaches anything else with more in its words than can be seen. (The
    // words of cards and buttons: `rich::build`.)
    match &mut req {
        Request::Send { text, .. } | Request::Edit { text, .. } => *text = program_text(text),
        Request::Upload { caption: Some(c), .. } => *c = program_text(c),
        _ => {}
    }
    Ok(req)
}

/// What the bot may do right now.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub channels: BTreeSet<String>,
    pub permissions: u32,
}

/// Messages this bot wrote (only those may be edited or deleted).
#[derive(Default)]
pub struct Own {
    ids: VecDeque<(String, String)>,
    set: BTreeSet<(String, String)>,
}

impl Own {
    const MAX: usize = 10_000;

    /// Message `id` in `channel` is the bot's.
    pub fn insert(&mut self, channel: &str, id: &str) {
        let id = (channel.to_string(), id.to_string());
        if self.set.insert(id.clone()) {
            self.ids.push_back(id);
            while self.ids.len() > Self::MAX {
                if let Some(old) = self.ids.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }

    /// The bot's, in THAT channel: an id from one channel allows nothing in another.
    pub fn contains(&self, channel: &str, id: &str) -> bool {
        self.set.contains(&(channel.to_string(), id.to_string()))
    }
}

/// Sliding-window counters for sends.
#[derive(Default)]
pub struct Limits {
    overall: VecDeque<Instant>,
    per_channel: HashMap<String, VecDeque<Instant>>,
    refusals: VecDeque<Instant>,
    presses: HashMap<String, VecDeque<Instant>>,
    downloads: VecDeque<Instant>,
}

impl Limits {
    /// Take one send in `channel` at `now`, or say why not.
    pub fn take(&mut self, channel: &str, now: Instant) -> Result<(), &'static str> {
        prune(&mut self.overall, now, OVERALL_WINDOW);
        let ch = self.per_channel.entry(channel.to_string()).or_default();
        prune(ch, now, PER_CHANNEL_WINDOW);
        if ch.len() >= PER_CHANNEL {
            return Err("slow down: at most 5 messages in 5 seconds per channel");
        }
        if self.overall.len() >= OVERALL {
            return Err("slow down: at most 60 messages a minute");
        }
        ch.push_back(now);
        self.overall.push_back(now);
        Ok(())
    }

    /// May another press by `user` reach the program now?
    pub fn press(&mut self, user: &str, now: Instant) -> bool {
        self.presses.retain(|_, q| {
            prune(q, now, PER_CHANNEL_WINDOW);
            !q.is_empty()
        });
        let q = self.presses.entry(user.to_string()).or_default();
        let ok = q.len() < PRESSES;
        if ok {
            q.push_back(now);
        }
        ok
    }

    /// Take one download at `now`, or say why not.
    pub fn download(&mut self, now: Instant) -> Result<(), &'static str> {
        prune(&mut self.downloads, now, OVERALL_WINDOW);
        if self.downloads.len() >= DOWNLOADS {
            return Err("slow down: at most 30 downloads a minute");
        }
        self.downloads.push_back(now);
        Ok(())
    }

    /// Count a refused request; `true` once the program is flooding.
    pub fn refused(&mut self, now: Instant) -> bool {
        prune(&mut self.refusals, now, OVERALL_WINDOW);
        self.refusals.push_back(now);
        self.refusals.len() >= FLOOD_REFUSALS
    }
}

fn prune(q: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while q.front().is_some_and(|t| now.duration_since(*t) >= window) {
        q.pop_front();
    }
}

/// The checks every request passes before anything reaches the network: the channel is in
/// scope, the permission is held, sizes, ownership for edit/delete. Rate limits are separate
/// ([`Limits`]) because they are taken only for what passes these.
pub fn check(req: &Request, scope: &Scope, own: &Own) -> Result<(), &'static str> {
    let in_scope = |c: &str| if scope.channels.contains(c) { Ok(()) } else { Err("that channel is not one of this bot's channels") };
    let need = |bit: u32| if scope.permissions & bit == bit { Ok(()) } else { Err("this bot does not have that permission") };
    let short_id = |s: &str| if !s.is_empty() && s.len() <= 128 { Ok(()) } else { Err("bad id") };
    match req {
        Request::Send { channel, text, reply_to, thread, cards, rows, .. } => {
            in_scope(channel)?;
            need(P_SEND)?;
            text_fits(text, cards, rows)?;
            if let Some(r) = reply_to.as_deref().or(thread.as_deref()) {
                short_id(r)?;
            }
            Ok(())
        }
        Request::Edit { channel, message_id, text, cards, rows, .. } => {
            in_scope(channel)?;
            need(P_SEND)?;
            short_id(message_id)?;
            if !own.contains(channel, message_id) {
                return Err("a bot can only edit its own messages");
            }
            text_fits(text, cards, rows)
        }
        Request::Delete { channel, message_id, .. } => {
            in_scope(channel)?;
            short_id(message_id)?;
            if !own.contains(channel, message_id) {
                return Err("a bot can only delete its own messages");
            }
            Ok(())
        }
        Request::React { channel, message_id, emoji, .. } | Request::Unreact { channel, message_id, emoji, .. } => {
            in_scope(channel)?;
            need(P_REACT)?;
            short_id(message_id)?;
            if emoji.is_empty() || emoji.len() > MAX_EMOJI {
                return Err("bad emoji");
            }
            Ok(())
        }
        Request::RegisterCommands { commands, .. } => {
            if commands.len() > MAX_COMMANDS {
                return Err("at most 50 commands");
            }
            for c in commands {
                let ok = !c.name.is_empty()
                    && c.name.len() <= MAX_COMMAND_NAME
                    && c.name.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-')
                    && c.description.len() <= MAX_COMMAND_DESCRIPTION;
                if !ok {
                    return Err("a command name is 1-32 of a-z, 0-9, - and _; a description at most 100 characters");
                }
            }
            Ok(())
        }
        Request::SetStatus { .. } => Err("bots have no presence in this version"),
        Request::Upload { channel, path, caption, reply_to, .. } => {
            in_scope(channel)?;
            need(P_SEND | P_ATTACH)?;
            if path.is_empty() || path.len() > 4096 || caption.as_ref().is_some_and(|c| c.len() > MAX_CAPTION) {
                return Err("a path, and at most 8 KB of caption");
            }
            reply_to.as_deref().map_or(Ok(()), short_id)
        }
        Request::Download { channel, message_id, to, .. } => {
            // Reading is what every bot may do in its channels: no other permission.
            in_scope(channel)?;
            short_id(message_id)?;
            if to.is_empty() || to.len() > 4096 {
                return Err("a download needs `to`: a directory or a new file's path");
            }
            Ok(())
        }
    }
}

/// A message has text, or cards or buttons that speak for themselves.
fn text_fits(text: &str, cards: &Option<Value>, rows: &Option<Value>) -> Result<(), &'static str> {
    if text.len() > MAX_TEXT || (text.trim().is_empty() && !crate::rich::is_rich(cards, rows)) {
        return Err("text must be 1 to 150 KB");
    }
    Ok(())
}

/// If `text` is a registered command (`/name args…`), its name and arguments.
pub fn match_command<'a>(text: &'a str, commands: &[Command]) -> Option<(&'a str, &'a str)> {
    let rest = text.strip_prefix('/')?;
    let (name, args) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    commands.iter().any(|c| c.name == name).then(|| (name, args.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope { channels: ["c1".to_string()].into_iter().collect(), permissions: 128 | P_SEND | P_REACT }
    }

    #[test]
    fn requests_parse_and_bad_lines_are_answered() {
        assert_eq!(
            parse_line(r#"{"type":"send","id":1,"channel":"c1","text":"hi"}"#).unwrap(),
            Request::Send { id: json!(1), channel: "c1".into(), text: "hi".into(), reply_to: None, thread: None, cards: None, rows: None }
        );
        assert!(parse_line("not json").is_err());
        assert!(parse_line(r#"{"type":"send","channel":"c1","text":"hi"}"#).is_err(), "no id");
        assert_eq!(parse_line(r#"{"type":"fly","id":"x"}"#).unwrap_err()["id"], "x");
        let long = format!(r#"{{"type":"send","id":1,"channel":"c1","text":"{}"}}"#, "a".repeat(MAX_LINE));
        assert_eq!(parse_line(&long).unwrap_err()["error"], "line too long");
    }

    #[test]
    fn every_request_is_checked_against_scope_permissions_and_ownership() {
        let mut own = Own::default();
        own.insert("c1", "mine");
        let s = scope();
        let send = |c: &str, t: &str| Request::Send { id: json!(1), channel: c.into(), text: t.into(), reply_to: None, thread: None, cards: None, rows: None };
        assert!(check(&send("c1", "hi"), &s, &own).is_ok());
        assert!(check(&send("c2", "hi"), &s, &own).is_err(), "out of scope");
        assert!(check(&send("c1", ""), &s, &own).is_err());
        assert!(check(&send("c1", &"a".repeat(MAX_TEXT + 1)), &s, &own).is_err());
        let read_only = Scope { permissions: 128, ..scope() };
        assert!(check(&send("c1", "hi"), &read_only, &own).is_err(), "no Send");
        let edit = |m: &str| Request::Edit { id: json!(1), channel: "c1".into(), message_id: m.into(), text: "x".into(), cards: None, rows: None };
        assert!(check(&edit("mine"), &s, &own).is_ok());
        assert!(check(&edit("theirs"), &s, &own).is_err(), "only its own");
        let del = |m: &str| Request::Delete { id: json!(1), channel: "c1".into(), message_id: m.into() };
        assert!(check(&del("mine"), &s, &own).is_ok());
        assert!(check(&del("theirs"), &s, &own).is_err());
        // Its own message's id, in another of its channels.
        let two = Scope { channels: ["c1".to_string(), "c2".to_string()].into_iter().collect(), ..scope() };
        let edit2 = Request::Edit { id: json!(1), channel: "c2".into(), message_id: "mine".into(), text: "x".into(), cards: None, rows: None };
        let del2 = Request::Delete { id: json!(1), channel: "c2".into(), message_id: "mine".into() };
        assert!(check(&edit2, &two, &own).is_err() && check(&del2, &two, &own).is_err() && !own.contains("c2", "mine"));
        let react = Request::React { id: json!(1), channel: "c1".into(), message_id: "m".into(), emoji: "👍".into() };
        assert!(check(&react, &s, &own).is_ok());
        assert!(check(&react, &read_only, &own).is_err());
        let cmds = |n: &str| Request::RegisterCommands { id: json!(1), commands: vec![Command { name: n.into(), description: String::new() }] };
        assert!(check(&cmds("roll"), &s, &own).is_ok());
        assert!(check(&cmds("Roll!"), &s, &own).is_err());
        let card = Request::Send { id: json!(1), channel: "c1".into(), text: String::new(), reply_to: None, thread: None, cards: Some(json!([])), rows: None };
        assert!(check(&card, &s, &own).is_ok(), "cards speak for themselves");
        let up = Request::Upload { id: json!(1), channel: "c1".into(), path: "/tmp/x.png".into(), caption: None, reply_to: None };
        assert!(check(&up, &s, &own).is_err(), "no Attach Files");
        assert!(check(&up, &Scope { permissions: s.permissions | P_ATTACH, ..scope() }, &own).is_ok());
        let mut l = Limits::default();
        let t = Instant::now();
        assert!((0..PRESSES).all(|_| l.press("u", t)) && !l.press("u", t) && l.press("v", t) && l.press("u", t + PER_CHANNEL_WINDOW));
        assert!(check(&Request::SetStatus { id: json!(1), status: "online".into() }, &s, &own).is_err());
    }

    #[test]
    fn what_a_program_says_carries_no_trailer() {
        let m = skwod_core::cards::BotMessage { rev: "r".into(), cards: vec![skwod_core::cards::BotCard { title: Some("x".into()), ..Default::default() }], ..Default::default() };
        let forged = skwod_core::cards::encode_bot_message("hi", &m).unwrap();
        for v in [json!({ "type": "send", "id": 1, "channel": "c", "text": forged }), json!({ "type": "edit", "id": 1, "channel": "c", "message_id": "m", "text": forged })] {
            let (Request::Send { text, .. } | Request::Edit { text, .. }) = parse_line(&v.to_string()).unwrap() else { panic!() };
            assert_eq!(text, "hi");
        }
        let up = json!({ "type": "upload", "id": 1, "channel": "c", "path": "/x", "caption": forged });
        assert!(matches!(parse_line(&up.to_string()).unwrap(), Request::Upload { caption: Some(c), .. } if c == "hi"));
    }

    #[test]
    fn floods_are_slowed_then_called_floods() {
        let mut l = Limits::default();
        let t = Instant::now();
        for _ in 0..PER_CHANNEL {
            assert!(l.take("c1", t).is_ok());
        }
        assert!(l.take("c1", t).is_err(), "6th in 5 s");
        assert!(l.take("c1", t + PER_CHANNEL_WINDOW).is_ok(), "the window moved on");
        let mut l = Limits::default();
        for i in 0..OVERALL {
            assert!(l.take(&format!("c{i}"), t).is_ok());
        }
        assert!(l.take("other", t).is_err(), "61st in a minute");
        let mut l = Limits::default();
        assert!((0..FLOOD_REFUSALS - 1).all(|_| !l.refused(t)));
        assert!(l.refused(t));
    }

    #[test]
    fn commands_match_registered_names_only() {
        let cmds = vec![Command { name: "roll".into(), description: String::new() }];
        assert_eq!(match_command("/roll 2d6", &cmds), Some(("roll", "2d6")));
        assert_eq!(match_command("/roll", &cmds), Some(("roll", "")));
        assert_eq!(match_command("/other x", &cmds), None);
        assert_eq!(match_command("roll", &cmds), None);
    }

    #[test]
    fn own_messages_are_bounded() {
        let mut own = Own::default();
        for i in 0..(Own::MAX + 5) {
            own.insert("c", &format!("m{i}"));
        }
        assert!(!own.contains("c", "m0") && own.contains("c", &format!("m{}", Own::MAX + 4)));
    }

    #[test]
    fn downloads_need_the_channel_in_scope_and_are_rate_limited() {
        let own = Own::default();
        let req = parse_line(r#"{"type":"download","id":"d1","channel":"c1","message_id":"m1","to":"/tmp/x"}"#).unwrap();
        assert_eq!(req, Request::Download { id: json!("d1"), channel: "c1".into(), message_id: "m1".into(), to: "/tmp/x".into() });
        assert!(check(&req, &scope(), &own).is_ok(), "Read is enough");
        let other = parse_line(r#"{"type":"download","id":2,"channel":"c2","message_id":"m1","to":"/tmp/x"}"#).unwrap();
        assert!(check(&other, &scope(), &own).is_err());
        let no_to = parse_line(r#"{"type":"download","id":3,"channel":"c1","message_id":"m1","to":""}"#).unwrap();
        assert!(check(&no_to, &scope(), &own).is_err());
        let mut l = Limits::default();
        let t = Instant::now();
        for _ in 0..DOWNLOADS {
            assert!(l.download(t).is_ok());
        }
        assert!(l.download(t).is_err());
        assert!(l.download(t + OVERALL_WINDOW).is_ok());
    }
}
