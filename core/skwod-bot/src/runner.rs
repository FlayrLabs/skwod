//! The run loop: keep the bot's member state current, turn what arrives in its channels into
//! events for its program, and carry out the program's requests after `protocol::check`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use skwod_core::SkwodClient;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::attach;
use crate::protocol::{self, Command, Limits, Own, Request, Scope};
use crate::rich;
use crate::Config;

/// Environment variables the bot's program keeps (plus `LC_*` and the maker's own `BOT_*`).
const CHILD_ENV: &[&str] = &["PATH", "HOME", "USER", "LOGNAME", "LANG", "TZ", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "PYTHONPATH", "NODE_PATH", "VIRTUAL_ENV"];

/// How often the bot looks for new messages.
const POLL: Duration = Duration::from_secs(2);
/// How often it re-reads its scope and hands its key to its channels' readers.
const RESCOPE: Duration = Duration::from_secs(30);
/// How often it gives its readers a fresh key (also at every start): a device that could not take
/// the last one, because it had not accepted the bot yet, can read the bot from then on.
const FRESH_KEYS: Duration = Duration::from_secs(24 * 3600);
/// Restart backoff for a program that exits, and the most restarts in a row.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Flood pauses before the bot stops for good.
const MAX_FLOOD_STOPS: u32 = 3;
/// How an error names a request that got no answer (`ClientError`).
pub(crate) const UNREACHED: &str = "transport error";

/// What was last seen of one message.
#[derive(Clone, PartialEq)]
struct Seen {
    text: Option<String>,
    edited: bool,
    deleted: bool,
}

struct State {
    client: Arc<SkwodClient>,
    cfg: Config,
    scope: Scope,
    names: BTreeMap<String, String>,
    members: HashMap<String, String>,
    seen: HashMap<String, HashMap<String, Seen>>,
    reactions: HashMap<String, BTreeSet<(String, String, String)>>,
    own: Own,
    limits: Limits,
    commands: Vec<Command>,
    rescoped: Option<Instant>,
    fresh_keys: Option<Instant>,
    /// What was last said in the log about keys and requests (`trouble_lines`).
    said: Said,
    keys_failing: bool,
    /// The bot's directory (its keys; `uploads` in it holds files being sent, encrypted).
    dir: PathBuf,
    /// The maker opted in (`--attachment-keys`): raw bodies, file keys included, reach the
    /// program as before. Off: files reach it as metadata only (`attach.rs`).
    attachment_keys: bool,
}

pub async fn run(client: Arc<SkwodClient>, cfg: Config, program: Vec<String>, keys: crate::keys::KeySource, dir: &Path, attachment_keys: bool) -> Result<(), String> {
    let mut st = State {
        client,
        cfg,
        scope: Scope::default(),
        names: BTreeMap::new(),
        members: HashMap::new(),
        seen: HashMap::new(),
        reactions: HashMap::new(),
        own: Own::default(),
        limits: Limits::default(),
        commands: Vec::new(),
        rescoped: None,
        fresh_keys: None,
        said: Said::new(),
        keys_failing: false,
        dir: dir.to_path_buf(),
        attachment_keys,
    };
    // Everything already there when the bot starts is history: not replayed.
    st.rescope(&mut Vec::new()).await;
    for ch in st.scope.channels.clone() {
        st.poll_channel(&ch, &mut Vec::new(), true).await;
    }
    let mut backoff = Duration::from_secs(1);
    let mut flood_stops = 0u32;
    loop {
        let started = Instant::now();
        let ended = st.run_child(&program, &keys).await;
        // "Kept flooding" means soon after the last pause, not once a month.
        if started.elapsed() > Duration::from_secs(600) {
            flood_stops = 0;
        }
        match ended {
            Exit::Flood => {
                flood_stops += 1;
                eprintln!("skwod-bot: the program sent too many refused requests; paused");
                if flood_stops >= MAX_FLOOD_STOPS {
                    return Err("stopped: the program kept flooding".into());
                }
                tokio::time::sleep(MAX_BACKOFF).await;
            }
            Exit::Exited(code) => {
                if started.elapsed() > Duration::from_secs(60) {
                    backoff = Duration::from_secs(1);
                }
                eprintln!("skwod-bot: the program exited ({code}); restarting in {}s", backoff.as_secs());
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            Exit::Fatal(e) => return Err(e),
        }
    }
}

/// When a line about a device was last logged, and how many like it were left out since.
type Said = HashMap<(&'static str, &'static str, String), (Instant, u32)>;

/// The same trouble with the same device is logged once in this long.
const SAY_AGAIN: Duration = Duration::from_secs(600);

/// Log lines for channel keys that were not handed over and requests that were not answered:
/// what, why, how many, and a short hash of the device. No message, key or id.
fn trouble_lines(said: &mut Said, trouble: Vec<skwod_core::KeyTrouble>, now: Instant) -> Vec<String> {
    let mut out = Vec::new();
    for t in trouble {
        let key = (t.what, t.why, t.device);
        let left_out = match said.get_mut(&key) {
            Some((at, n)) if now.saturating_duration_since(*at) < SAY_AGAIN => {
                *n = n.saturating_add(t.count);
                continue;
            }
            Some((_, n)) => *n,
            None => 0,
        };
        out.push(format!("skwod-bot: {}: {} (device {}, {} now, {left_out} since the last line)", key.0, key.1, key.2, t.count));
        if said.len() >= 1_000 {
            said.clear();
        }
        said.insert(key, (now, 0));
    }
    out
}

enum Exit {
    Exited(String),
    Flood,
    Fatal(String),
}

/// `channel_renamed {channel, name}` for each channel that stays in scope and gained a name or
/// changed it (a channel added or removed gets its own event). A program may have seen such a
/// channel nameless in `ready` (the startup read of names failed) or under its old name.
/// Additive: a program that ignores unknown events is unaffected.
fn renamed(was: &BTreeSet<String>, now: &BTreeSet<String>, old: &BTreeMap<String, String>, names: &BTreeMap<String, String>) -> Vec<Value> {
    was.intersection(now)
        .filter_map(|ch| {
            let name = names.get(ch)?;
            (old.get(ch) != Some(name)).then(|| json!({ "type": "channel_renamed", "channel": ch, "name": name }))
        })
        .collect()
}

impl State {
    async fn run_child(&mut self, program: &[String], keys: &crate::keys::KeySource) -> Exit {
        let mut cmd = tokio::process::Command::new(&program[0]);
        cmd.args(&program[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(true);
        // The program gets nothing of ours: a clean environment with only what programs need to
        // run, and never the variable the passphrase came from.
        cmd.env_clear();
        for (k, v) in std::env::vars_os() {
            let name = k.to_string_lossy();
            let passes = CHILD_ENV.contains(&name.as_ref()) || name.starts_with("LC_") || name.starts_with("BOT_");
            if passes && !matches!(keys, crate::keys::KeySource::PassphraseEnv(p) if *p == name) {
                cmd.env(&k, &v);
            }
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return Exit::Fatal(format!("cannot start the program: {e}")),
        };
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else { return Exit::Fatal("no pipes".into()) };
        let (tx, mut rx) = mpsc::channel::<Result<String, ()>>(64);
        tokio::spawn(read_lines(stdout, tx));
        let mut out = vec![self.ready()];
        let mut tick = tokio::time::interval(POLL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            for v in out.drain(..) {
                trace("->", &v);
                let mut line = v.to_string();
                line.push('\n');
                if line.len() > protocol::MAX_LINE {
                    continue; // never write what the program may refuse to read
                }
                if stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
            }
            let _ = stdin.flush().await;
            tokio::select! {
                status = child.wait() => {
                    return Exit::Exited(status.map(|s| s.to_string()).unwrap_or_else(|e| e.to_string()));
                }
                // Nothing more once the program closes its output (its exit is waited for above).
                Some(line) = rx.recv() => {
                    let reply = match line {
                        Ok(l) if l.trim().is_empty() => continue,
                        Ok(l) => match protocol::parse_line(&l) {
                            Ok(req) => self.handle(req, &mut out).await,
                            Err(e) => e,
                        },
                        Err(()) => protocol::error(&Value::Null, "line too long"),
                    };
                    trace("<-", &reply);
                    // (What failed because the server could not be reached is not the program's doing.)
                    let blamed = reply["type"] == "error" && !reply.to_string().contains(UNREACHED) && !reply.to_string().contains("http status 5");
                    if blamed && self.limits.refused(Instant::now()) {
                        let _ = child.kill().await;
                        return Exit::Flood;
                    }
                    out.push(reply);
                }
                _ = tick.tick() => {
                    self.poll(&mut out).await;
                }
            }
        }
    }

    fn ready(&self) -> Value {
        json!({
            "type": "ready",
            "bot": { "id": self.cfg.bot_id, "name": self.cfg.username, "server": self.cfg.server_id },
            "permissions": self.scope.permissions,
            "channels": self.scope.channels.iter().map(|c| json!({ "id": c, "name": self.names.get(c) })).collect::<Vec<_>>(),
        })
    }

    async fn rescope(&mut self, out: &mut Vec<Value>) {
        self.rescoped = Some(Instant::now());
        let (channels, permissions) = match self.client.bot_scope().await {
            Ok(s) => s,
            Err(e) => {
                out.push(json!({ "type": "error", "error": format!("cannot read this bot's channels: {e}") }));
                return;
            }
        };
        // The names before this read, when there is a new read to compare them with.
        let old_names = match self.client.list_channels(self.cfg.server_id.clone()).await {
            Ok(list) => Some(std::mem::replace(&mut self.names, list.into_iter().filter_map(|c| c.name.map(|n| (c.channel_id, n))).collect())),
            Err(_) => None,
        };
        if let Ok(members) = self.client.list_members(self.cfg.server_id.clone()).await {
            self.members = members.into_iter().map(|m| (m.user_id, m.username)).collect();
        }
        let new: BTreeSet<String> = channels.into_iter().collect();
        trace("scope", &json!({ "type": format!("{} channels, permissions {permissions}", new.len()) }));
        for gone in self.scope.channels.difference(&new) {
            out.push(json!({ "type": "channel_removed", "channel": gone }));
            self.seen.remove(gone);
            self.reactions.remove(gone);
        }
        if let Some(old) = &old_names {
            out.extend(renamed(&self.scope.channels, &new, old, &self.names));
        }
        let added: Vec<String> = new.difference(&self.scope.channels).cloned().collect();
        self.scope = Scope { channels: new, permissions };
        for ch in added {
            // Its history is not the bot's: only what arrives from now on.
            self.poll_channel(&ch, &mut Vec::new(), true).await;
            out.push(json!({ "type": "channel_added", "channel": ch, "name": self.names.get(&ch) }));
        }
        if !self.scope.channels.is_empty() && self.fresh_keys.is_none_or(|t| t.elapsed() >= FRESH_KEYS) {
            self.fresh_keys = Some(Instant::now());
            self.client.bot_fresh_keys().await;
        }
        let mut failed = 0;
        for ch in self.scope.channels.clone() {
            if let Err(e) = self.client.sync_channel_membership(ch, self.cfg.server_id.clone(), self.cfg.bot_id.clone()).await {
                trace("keys", &json!({ "type": "failed", "error": e.to_string() }));
                failed += 1;
            }
        }
        // (Every 30 seconds while the server is away: said when it starts and when it ends.)
        if (failed > 0) != self.keys_failing {
            self.keys_failing = failed > 0;
            match failed {
                0 => eprintln!("skwod-bot: the channel keys could be checked again"),
                n => eprintln!("skwod-bot: the keys of {n} channel(s) could not be checked"),
            }
        }
        self.say_trouble().await;
    }

    async fn say_trouble(&mut self) {
        for line in trouble_lines(&mut self.said, self.client.take_key_trouble().await, Instant::now()) {
            eprintln!("{line}");
        }
    }

    async fn poll(&mut self, out: &mut Vec<Value>) {
        let _ = self.client.process_control_inbox(self.cfg.bot_id.clone()).await;
        if self.rescoped.is_none_or(|t| t.elapsed() >= RESCOPE) {
            self.rescope(out).await;
        }
        for ch in self.scope.channels.clone() {
            self.poll_channel(&ch, out, false).await;
        }
        self.say_trouble().await;
    }

    /// New, edited and deleted messages and reaction changes in `channel`. `quiet`: only learn
    /// what is there (startup, a channel just added).
    async fn poll_channel(&mut self, channel: &str, out: &mut Vec<Value>, quiet: bool) {
        let msgs = match self.client.fetch_channel_messages(channel.to_string(), self.cfg.bot_id.clone()).await {
            Ok(m) => m,
            Err(e) => {
                trace("fetch", &json!({ "type": "failed", "error": e.to_string() }));
                return;
            }
        };
        trace("fetch", &json!({ "type": format!("{} rows", msgs.len()) }));
        // The first look at a channel is always history, also when an earlier one failed.
        let quiet = quiet || !self.seen.contains_key(channel);
        let seen = self.seen.entry(channel.to_string()).or_default();
        let mut presses = Vec::new();
        for m in msgs {
            if m.is_system || m.is_undecryptable {
                continue;
            }
            let mine = m.author_id.as_deref() == Some(skwod_core::SELF_AUTHOR) || m.author_id.as_deref() == Some(self.cfg.bot_id.as_str());
            if mine {
                self.own.insert(channel, &m.message_id);
            }
            let now = Seen { text: m.content.clone(), edited: m.is_edited, deleted: m.is_deleted };
            let before = seen.insert(m.message_id.clone(), now.clone());
            if quiet || mine || before.as_ref() == Some(&now) {
                continue;
            }
            // A press (whatever state it is in) is never a message to the program.
            if let Some(text) = now.text.as_deref().filter(|t| skwod_core::cards::is_press(t)) {
                if before.is_none() && !now.deleted {
                    presses.push((m.message_id.clone(), m.author_id.clone().unwrap_or_default(), text.to_string(), now.edited));
                }
                continue;
            }
            let author = m.author_id.clone().unwrap_or_default();
            let author_name = self.members.get(&author).cloned();
            match before {
                None if !now.deleted => {
                    let shown = attach::shown(now.text.as_deref().unwrap_or_default(), self.attachment_keys);
                    let text = shown.text.clone();
                    let mut ev = json!({
                        "type": "message", "channel": channel, "id": m.message_id, "author": author, "author_name": author_name,
                        "text": text, "reply_to": m.reply_to_id, "created_at": m.created_at,
                    });
                    with_parts(&mut ev, shown);
                    out.push(ev);
                    if let Some((name, args)) = protocol::match_command(&text, &self.commands) {
                        out.push(json!({ "type": "command", "channel": channel, "id": m.message_id, "author": author, "author_name": author_name, "name": name, "args": args }));
                    }
                }
                Some(b) if now.deleted && !b.deleted => out.push(json!({ "type": "message_delete", "channel": channel, "id": m.message_id })),
                Some(b) if !now.deleted && (b.text != now.text || b.edited != now.edited) => {
                    let mut ev = json!({ "type": "message_edit", "channel": channel, "id": m.message_id, "author": author, "text": Value::Null });
                    if let Some(raw) = now.text.as_deref() {
                        let shown = attach::shown(raw, self.attachment_keys);
                        ev["text"] = json!(shown.text);
                        with_parts(&mut ev, shown);
                    }
                    out.push(ev);
                }
                _ => {}
            }
        }
        for (id, by, text, edited) in presses {
            self.pressed(channel, &id, &by, &text, edited, out).await;
        }
        let now: BTreeSet<(String, String, String)> = self
            .client
            .channel_reactions(channel.to_string())
            .await
            .into_iter()
            .filter(|r| r.user_id != self.cfg.bot_id && r.user_id != skwod_core::SELF_AUTHOR)
            .filter_map(|r| r.emoji.map(|e| (r.message_id, r.user_id, e)))
            .collect();
        let before = self.reactions.insert(channel.to_string(), now.clone()).unwrap_or_default();
        if quiet {
            return;
        }
        for (message_id, user, emoji) in now.difference(&before) {
            out.push(json!({ "type": "reaction", "channel": channel, "message_id": message_id, "user": user, "emoji": emoji, "added": true }));
        }
        for (message_id, user, emoji) in before.difference(&now) {
            out.push(json!({ "type": "reaction", "channel": channel, "message_id": message_id, "user": user, "emoji": emoji, "added": false }));
        }
    }

    /// A press arrived in `channel`. `by` is the author the engine verified; the buttons, and who
    /// may press them, are the bot's own message as this device holds it. One that breaks a rule
    /// is dropped (`rich::check_press`).
    async fn pressed(&mut self, channel: &str, id: &str, by: &str, body: &str, edited: bool, out: &mut Vec<Value>) {
        let Some(press) = skwod_core::cards::decode_press(body) else { return };
        let text = self.own.contains(channel, &press.message).then(|| self.client.bot_cached_text(&self.cfg.bot_id, channel, &press.message)).flatten();
        let target = text.clone().and_then(skwod_core::cards::bot_message);
        let by_bot = self.client.verified_bot_ids(self.cfg.server_id.clone()).await.iter().any(|b| b == by);
        let p = rich::Pressed { press: &press, by, edited, by_bot, target: target.as_ref(), now: crate::now_ms() };
        if let Err(why) = rich::check_press(&p, &self.cfg.bot_id) {
            trace("press", &json!({ "type": "dropped", "id": id, "error": why }));
            return;
        }
        if !self.limits.press(by, Instant::now()) {
            trace("press", &json!({ "type": "dropped", "id": id, "error": "too many" }));
            return;
        }
        let (Some(text), Some(m)) = (text, target) else { return };
        out.push(json!({
            "type": "press", "channel": channel, "id": id, "message_id": press.message, "user": by, "user_name": self.members.get(by),
            "action": press.action, "values": press.values, "message": rich::describe(&text, &m),
        }));
    }

    /// The text of a message with cards and controls, its pictures uploaded. Also the uploads, to
    /// link to the message and then let go of.
    async fn rich_text(&mut self, cards: Option<Value>, rows: Option<Value>, text: &str, editing: Option<(&str, &str)>) -> Result<(String, Vec<(String, String)>), String> {
        let before = match editing {
            Some((channel, id)) => Some(self.client.bot_cached_text(&self.cfg.bot_id, channel, id).and_then(skwod_core::cards::bot_message).unwrap_or_default()),
            None => None,
        };
        let rev = hex::encode(skwod_crypto::random_bytes::<8>());
        let (mut m, jobs) = rich::build(cards, rows, text, &self.cfg.creator_id, before.as_ref(), rev)?;
        if !jobs.is_empty() && self.scope.permissions & protocol::P_ATTACH == 0 {
            return Err("this bot does not have permission to attach files".into());
        }
        rich::text_of(&m, text)?; // too long? before anything is uploaded
        let mut ups = Vec::new();
        for job in &jobs {
            match self.upload(&job.path, rich::MAX_CARD_IMAGE).await {
                Ok(f) if f.kind == "image" => {
                    rich::put_image(&mut m, job, &f.prepared, f.blob.clone(), f.mime);
                    ups.push((f.prepared.upload_id, f.blob));
                }
                Ok(f) => {
                    ups.push((f.prepared.upload_id, f.blob));
                    self.let_go(&ups, true).await;
                    return Err("a card's picture is a PNG, JPEG, GIF or WebP file".into());
                }
                Err(e) => {
                    self.let_go(&ups, true).await;
                    return Err(e);
                }
            }
        }
        match rich::text_of(&m, text) {
            Ok(t) => Ok((t, ups)),
            Err(e) => {
                self.let_go(&ups, true).await;
                Err(e)
            }
        }
    }

    async fn let_go(&self, ups: &[(String, String)], failed: bool) {
        for (id, _) in ups {
            self.client.release_upload(id.clone(), failed).await;
        }
    }

    /// Encrypt and upload one file.
    async fn upload(&self, path: &Path, max: u64) -> Result<SentFile, String> {
        let real = path.canonicalize().map_err(|_| format!("cannot read {}", path.display()))?;
        let home = self.dir.canonicalize().map_err(|e| e.to_string())?;
        if real.starts_with(&home) {
            return Err("that file is in the bot's own directory (its keys are there)".into());
        }
        let meta = std::fs::metadata(&real).map_err(|_| format!("cannot read {}", path.display()))?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > max {
            return Err(format!("{} is not a file of 1 byte to {} MB", path.display(), max / 1024 / 1024));
        }
        // Read once, into the encrypted copy and the preview alike.
        let bytes = std::fs::read(&real).map_err(|_| format!("cannot read {}", path.display()))?;
        let (kind, mime) = rich::file_type(&real, &bytes);
        let thumb = if kind == "image" { tokio::task::spawn_blocking(move || rich::preview(&bytes)).await.ok().flatten() } else { None };
        let work = home.join("uploads");
        let prepared = self.client.prepare_upload(real.to_string_lossy().into_owned(), work.to_string_lossy().into_owned(), false).await.map_err(|e| e.to_string())?;
        match self.client.finish_upload(prepared.upload_id.clone()).await {
            Ok(blob) => {
                let name = real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
                Ok(SentFile { prepared, blob, kind, mime, thumb, name })
            }
            Err(e) => {
                self.client.release_upload(prepared.upload_id, true).await;
                Err(format!("the upload failed: {e}"))
            }
        }
    }

    async fn handle(&mut self, req: Request, out: &mut Vec<Value>) -> Value {
        let id = req.id().clone();
        if let Err(why) = protocol::check(&req, &self.scope, &self.own) {
            return protocol::error(&id, why);
        }
        let c = self.client.clone();
        let (server, me) = (self.cfg.server_id.clone(), self.cfg.bot_id.clone());
        let result: Result<Value, String> = match req {
            Request::Send { channel, mut text, reply_to, thread, cards, rows, .. } => {
                if let Err(why) = self.limits.take(&channel, Instant::now()) {
                    return protocol::error(&id, why);
                }
                let mut ups = Vec::new();
                if rich::is_rich(&cards, &rows) {
                    (text, ups) = match self.rich_text(cards, rows, &text, None).await {
                        Ok(t) => t,
                        Err(why) => return protocol::error(&id, &why),
                    };
                }
                let _ = c.sync_channel_membership(channel.clone(), server, me).await;
                let sent = c.send_channel_message_with(channel.clone(), text, reply_to.or(thread), ups.iter().map(|u| u.1.clone()).collect()).await;
                self.let_go(&ups, sent.is_err()).await;
                sent.map(|mid| {
                    self.own.insert(&channel, &mid);
                    json!({ "message_id": mid })
                })
                .map_err(|e| e.to_string())
            }
            Request::Edit { channel, message_id, mut text, cards, rows, .. } => {
                if let Err(why) = self.limits.take(&channel, Instant::now()) {
                    return protocol::error(&id, why);
                }
                if rich::is_rich(&cards, &rows) {
                    text = match self.rich_text(cards, rows, &text, Some((&channel, &message_id))).await {
                        Ok((t, _)) => t,
                        Err(why) => return protocol::error(&id, &why),
                    };
                }
                c.edit_channel_message(channel, message_id, text).await.map(|_| json!({})).map_err(|e| e.to_string())
            }
            Request::Delete { channel, message_id, .. } => c.delete_channel_message(channel, message_id).await.map(|_| json!({})).map_err(|e| e.to_string()),
            Request::React { channel, message_id, emoji, .. } => {
                if let Err(why) = self.limits.take(&channel, Instant::now()) {
                    return protocol::error(&id, why);
                }
                c.add_reaction(channel, message_id, emoji).await.map(|_| json!({})).map_err(|e| e.to_string())
            }
            Request::Unreact { channel, message_id, emoji, .. } => c.remove_reaction(channel, message_id, emoji).await.map(|_| json!({})).map_err(|e| e.to_string()),
            Request::RegisterCommands { commands, .. } => {
                self.commands = commands;
                Ok(json!({ "registered": self.commands.len() }))
            }
            Request::Upload { channel, path, caption, reply_to, .. } => {
                if let Err(why) = self.limits.take(&channel, Instant::now()) {
                    return protocol::error(&id, why);
                }
                match self.upload(Path::new(&path), rich::MAX_FILE).await {
                    Ok(f) => {
                        let body = rich::attachment_body(&f.name, f.kind, f.mime, &f.prepared, &f.blob, f.thumb, caption.as_deref());
                        let _ = c.sync_channel_membership(channel.clone(), server, me).await;
                        let sent = c.send_channel_message_with(channel.clone(), body, reply_to, vec![f.blob.clone()]).await;
                        self.let_go(&[(f.prepared.upload_id, f.blob)], sent.is_err()).await;
                        sent.map(|mid| {
                            self.own.insert(&channel, &mid);
                            json!({ "message_id": mid })
                        })
                        .map_err(|e| e.to_string())
                    }
                    Err(e) => Err(e),
                }
            }
            Request::Download { channel, message_id, to, .. } => {
                if let Err(why) = self.limits.download(Instant::now()) {
                    return protocol::error(&id, why);
                }
                self.download(&channel, &message_id, Path::new(&to)).await
            }
            Request::SetStatus { .. } => Err("not supported".into()),
        };
        let _ = out;
        match result {
            Ok(extra) => protocol::ok_with(&id, extra),
            Err(e) => protocol::error(&id, &e),
        }
    }
}

/// The file and app kind of a body, beside its words.
fn with_parts(ev: &mut Value, shown: attach::Shown) {
    if let Some(a) = shown.attachment {
        ev["attachment"] = a;
    }
    if let Some(k) = shown.kind {
        ev["kind"] = json!(k);
    }
}

impl State {
    /// `download`: the file of a message the bot saw arrive in `channel`, fetched, verified
    /// against the digest its sender sealed in, decrypted, and written to `to` (a directory, or
    /// a new file's path) outside the bot's own directory. Never overwrites a file.
    async fn download(&self, channel: &str, message_id: &str, to: &Path) -> Result<Value, String> {
        let raw = self.seen.get(channel).and_then(|m| m.get(message_id)).filter(|s| !s.deleted).and_then(|s| s.text.clone());
        let raw = raw.ok_or("no such message in that channel (only ones that arrived while the bot runs)")?;
        let d = attach::descriptor(&raw).ok_or("that message has no file")?;
        if d.size == 0 || d.size > attach::MAX_DOWNLOAD {
            return Err("a bot downloads files of 1 byte to 25 MB".into());
        }
        let Some((key, digest)) = d.secret.clone() else { return Err("that file was sent by an older app and cannot be downloaded here".into()) };
        let home = self.dir.canonicalize().map_err(|e| e.to_string())?;
        let target = if to.is_dir() { to.join(attach::safe_name(&d.name)) } else { to.to_path_buf() };
        let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let parent = parent.canonicalize().map_err(|_| format!("{} is not a directory", parent.display()))?;
        if parent.starts_with(&home) {
            return Err("that is in the bot's own directory (its keys are there)".into());
        }
        let file_name = target.file_name().ok_or("`to` names no file")?;
        let target = parent.join(file_name);
        if target.exists() {
            return Err(format!("{} already exists", target.display()));
        }
        let len = d.ciphertext_len().ok_or("that file is too large")?;
        let blob = self.client.bot_fetch_blob(&d.blob_id, len).await.map_err(|e| format!("the download failed: {e}"))?;
        let plain = skwod_crypto::attachment::decrypt(&blob, &key, &digest, d.size).map_err(|_| "the file does not match what its sender sealed; nothing was written".to_string())?;
        write_new(&target, &plain)?;
        Ok(json!({ "path": target.to_string_lossy(), "name": d.name, "mime": d.mime, "size": d.size }))
    }
}

/// Create `path` (never an existing file), owner-only, with `bytes`.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    f.write_all(bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// A file encrypted and on the host.
struct SentFile {
    prepared: skwod_core::PreparedUpload,
    blob: String,
    kind: &'static str,
    mime: &'static str,
    thumb: Option<String>,
    name: String,
}

/// `SKWOD_BOT_TRACE=1`: name each event and answer on standard error (types, ids and errors
/// only: never message text).
fn trace(dir: &str, v: &Value) {
    if std::env::var_os("SKWOD_BOT_TRACE").is_some() {
        eprintln!("skwod-bot {dir} {} {} {}", v["type"].as_str().unwrap_or("?"), v["id"], v["error"].as_str().unwrap_or(""));
    }
}

/// Lines from the program, each at most `MAX_LINE` bytes: a longer one is reported (`Err`) and
/// skipped to its end, never buffered whole.
async fn read_lines(stdout: tokio::process::ChildStdout, tx: mpsc::Sender<Result<String, ()>>) {
    let mut reader = BufReader::new(stdout);
    loop {
        let mut buf = Vec::new();
        let n = match (&mut reader).take(protocol::MAX_LINE as u64 + 1).read_until(b'\n', &mut buf).await {
            Ok(n) => n,
            Err(_) => return,
        };
        if n == 0 {
            return;
        }
        if buf.last() != Some(&b'\n') && buf.len() > protocol::MAX_LINE {
            // Too long: drop the rest of this line.
            let mut sink = Vec::new();
            loop {
                sink.clear();
                match (&mut reader).take(64 * 1024).read_until(b'\n', &mut sink).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) if sink.last() == Some(&b'\n') => break,
                    Ok(_) => {}
                }
            }
            if tx.send(Err(())).await.is_err() {
                return;
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
        if tx.send(Ok(line)).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_trouble_is_logged_once_in_ten_minutes() {
        let t = |count| vec![skwod_core::KeyTrouble { what: "a channel key was not handed over", why: "the server refused", device: "0a1b2c3d".into(), count }];
        let (mut said, at) = (Said::new(), Instant::now());
        assert_eq!(trouble_lines(&mut said, t(1), at), ["skwod-bot: a channel key was not handed over: the server refused (device 0a1b2c3d, 1 now, 0 since the last line)"]);
        assert!(trouble_lines(&mut said, t(2), at + Duration::from_secs(30)).is_empty());
        assert_eq!(trouble_lines(&mut said, t(1), at + SAY_AGAIN), ["skwod-bot: a channel key was not handed over: the server refused (device 0a1b2c3d, 1 now, 2 since the last line)"]);
    }

    fn set(ids: &[&str]) -> BTreeSet<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }
    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn renamed_names_a_channel_that_was_nameless_or_renamed() {
        let was = set(&["a", "b", "c", "gone"]);
        let now = set(&["a", "b", "c", "new"]);
        let old = map(&[("b", "old-b"), ("c", "same"), ("gone", "x")]);
        let names = map(&[("a", "approvals"), ("b", "new-b"), ("c", "same"), ("new", "fresh"), ("gone", "x")]);
        let out = renamed(&was, &now, &old, &names);
        assert_eq!(
            out,
            vec![
                json!({ "type": "channel_renamed", "channel": "a", "name": "approvals" }),
                json!({ "type": "channel_renamed", "channel": "b", "name": "new-b" }),
            ],
            "only channels in scope before and after; added and removed ones have their own events"
        );
    }

    #[test]
    fn renamed_never_sends_a_lost_name() {
        let both = set(&["a"]);
        assert!(renamed(&both, &both, &map(&[("a", "approvals")]), &BTreeMap::new()).is_empty());
        assert!(renamed(&both, &both, &map(&[("a", "approvals")]), &map(&[("a", "approvals")])).is_empty());
    }
}
