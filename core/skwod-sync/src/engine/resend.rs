//! Channel messages a device could not read: asking for them again until they are answered, and
//! answering every such request or saying why not.
//!
//! The first request is made when the row is met (`ask_channel_again`). It used to be the only
//! one: lost on its way, or dropped by the other side, the row said "asking X to resend" for
//! good. No wire change: a repeat is the same `RetryRequest`.

use super::accounts::{MAX_RETRY_IDS, SENT_RETENTION_MS};
use super::pacing::FailKind;
use super::*;

const MIN: i64 = 60 * 1000;
const HOUR: i64 = 60 * MIN;

/// An unanswered request is repeated this long after it was first made, and then no more. Each
/// step counts once for a row, across restarts too: what is kept is when its author's device was
/// last asked, and the steps that fell due since then make ONE repeat.
const REPEAT_AT: [i64; 6] = [10 * MIN, HOUR, 6 * HOUR, 24 * HOUR, 3 * 24 * HOUR, 7 * 24 * HOUR];
/// Repeats are looked at this often…
const REPEAT_GAP: Duration = Duration::from_secs(30);
/// …for at most this many devices at a time…
const REPEAT_DEVICES: usize = 2;
/// …with at most this many requests each (of [`MAX_RETRY_IDS`] rows, the newest first; the rest
/// waits for the next step).
const REPEAT_CHUNKS: usize = 3;
/// `retry_asked` keys that hold when a device was last asked again for a channel's rows
/// (`at_ms`). An earlier build ignores them.
const AGAIN: &str = "again:";

/// Requests kept because they could not be looked at just now, and how often each is tried.
const MAX_LATER: usize = 64;
const LATER_TRIES: u32 = 6;
/// Of those places, one device may take this many (one for a channel)…
const LATER_PER_DEVICE: usize = 8;
/// …all devices of one user this many…
const LATER_PER_USER: usize = 16;
/// …with at most this many messages each.
const LATER_IDS: usize = 1_000;
/// A device's requests are answered at once this often in a minute, for one channel and for
/// all of them, and those of all devices of its user; more are put together and answered after
/// [`ASK_PAUSE`].
const ASKS_PER_CHANNEL: usize = 6;
const ASKS_PER_DEVICE: usize = 30;
const ASKS_PER_USER: usize = 60;
pub(super) const ASK_PAUSE: Duration = Duration::from_secs(60);

/// A channel key that did not reach a device is handed over again after this long…
const HAND_OFF_AGAIN: Duration = Duration::from_secs(30);
/// …this many times; after that the next message in the channel does it.
const HAND_OFF_TRIES: u8 = 5;
/// The short pause before a failed hand-off is tried once more, ahead of the message…
const RETRY_PAUSE: Duration = Duration::from_millis(500);
/// …at most this often for one device: one that cannot be reached must not slow every message.
const RETRY_EVERY: Duration = Duration::from_secs(600);

/// Most [`KeyTrouble`] entries kept for whoever drains them (the apps do not).
const MAX_TROUBLE: usize = 64;

/// A channel key that did not get through, or a "send it again" request that was not answered.
/// For a log: no content, no key, no id (the device is a short hash of its address).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTrouble {
    pub what: &'static str,
    pub why: &'static str,
    /// First 8 hex digits of SHA-256 over "<user id>.<device id>".
    pub device: String,
    /// How many channels (a hand-off) or messages (a request) this was about.
    pub count: u32,
}

/// A request that could not be looked at (the host was away): tried again soon.
pub(super) struct Later {
    sender: DeviceAddress,
    channel_id: String,
    ids: Vec<String>,
    tries: u32,
    at: Instant,
}

/// In memory only.
#[derive(Default)]
pub(super) struct Resend {
    /// When repeats were last looked at.
    looked: Option<Instant>,
    /// Devices a repeat could not be sent to: how often, and since when.
    unsent: HashMap<(String, DeviceAddress), (u32, Instant)>,
    later: Vec<Later>,
    /// The requests of the last minute: who asked, for which channel.
    asked: std::collections::VecDeque<(Instant, DeviceAddress, String)>,
    /// Channels whose key did not reach everybody: since when, and how often tried again.
    pub(super) owed_keys: BTreeMap<String, (Instant, u8)>,
    trouble: Vec<KeyTrouble>,
    /// Devices a hand-off was retried for in vain, and when.
    retried: HashMap<DeviceAddress, Instant>,
}

fn why(e: &EngineError) -> &'static str {
    match e {
        EngineError::Protocol(why) => why,
        _ => match FailKind::of(e) {
            FailKind::Transport => "the server could not be reached",
            FailKind::RateLimited => "the server said slow down",
            FailKind::Refused => "the server refused",
            FailKind::Held => "its key is on hold here",
            FailKind::Other => "it could not be sealed",
        },
    }
}

/// Worth another try in a moment.
fn passing(e: &EngineError) -> bool {
    matches!(e, EngineError::Client(e) if worth_asking_again(e))
}

/// Is a repeat due now for a row first asked for at `asked`, if its author's device was last
/// asked again at `last` (0: never)?
fn repeat_due(asked: i64, last: i64, now: i64) -> bool {
    now - asked <= SENT_RETENTION_MS && REPEAT_AT.iter().any(|step| asked + step > last && asked + step <= now)
}

#[cfg(test)]
impl Resend {
    /// Of each place taken in `later`: how many messages, for how many channels of that device.
    pub(super) fn later_places(&self) -> Vec<(usize, usize)> {
        self.later.iter().map(|l| (l.ids.len(), self.later.iter().filter(|o| o.sender == l.sender && o.channel_id == l.channel_id).count())).collect()
    }
}

impl Engine {
    pub(super) fn note_trouble(&mut self, what: &'static str, why: &'static str, device: &DeviceAddress, count: usize) {
        let count = count as u32;
        let hash = sha2::Sha256::digest(format!("{}.{}", device.user_id, device.device_id));
        let device: String = hash.iter().take(4).map(|b| format!("{b:02x}")).collect();
        if let Some(t) = self.resend.trouble.iter_mut().find(|t| t.what == what && t.why == why && t.device == device) {
            t.count = t.count.saturating_add(count);
        } else {
            if self.resend.trouble.len() >= MAX_TROUBLE {
                self.resend.trouble.remove(0);
            }
            self.resend.trouble.push(KeyTrouble { what, why, device, count });
        }
    }

    /// Drain what went wrong with channel keys and re-send requests (for `skwod-bot`'s log).
    pub fn take_key_trouble(&mut self) -> Vec<KeyTrouble> {
        std::mem::take(&mut self.resend.trouble)
    }

    // ---- asking ----

    /// Ask again for channel rows whose request got no answer (see [`REPEAT_AT`]).
    pub(super) async fn repeat_asks(&mut self) {
        if self.passive || self.resend.looked.is_some_and(|t| t.elapsed() < REPEAT_GAP) {
            return;
        }
        self.resend.looked = Some(Instant::now());
        let now = now_ms() as i64;
        let again = |channel: &str, device: &DeviceAddress| format!("{AGAIN}{channel}:{}", device.name().unwrap_or_default());
        let mut waiting: BTreeMap<(String, DeviceAddress), Vec<(i64, String)>> = BTreeMap::new();
        for (key, ask) in &self.acct.retry_asked {
            if let Some((channel, mid)) = key.strip_prefix("ch:").and_then(|k| k.split_once(':')) {
                waiting.entry((channel.to_string(), ask.device.clone())).or_default().push((ask.at_ms, mid.to_string()));
            }
        }
        // Nothing is waited for there any more: neither is the mark.
        let marks: HashSet<String> = waiting.keys().map(|(c, d)| again(c, d)).collect();
        self.acct.retry_asked.retain(|k, _| !k.starts_with(AGAIN) || marks.contains(k));
        self.resend.unsent.retain(|k, _| waiting.contains_key(k));
        let mut due: Vec<(i64, String, DeviceAddress, Vec<String>)> = Vec::new();
        for ((channel, device), mut rows) in waiting {
            let held_off = self.resend.unsent.get(&(channel.clone(), device.clone())).is_some_and(|(n, at)| at.elapsed() < Duration::from_secs(600 << (*n).min(6)));
            if held_off || self.blocked.contains(&device.user_id) || !self.accepts_device(&device) {
                continue;
            }
            let last = self.acct.retry_asked.get(&again(&channel, &device)).map_or(0, |a| a.at_ms);
            rows.retain(|(asked, _)| repeat_due(*asked, last, now));
            if !rows.is_empty() {
                rows.sort_by_key(|(asked, _)| std::cmp::Reverse(*asked));
                due.push((last, channel, device, rows.into_iter().map(|(_, mid)| mid).collect()));
            }
        }
        // Whoever was asked longest ago goes first.
        due.sort_by_key(|(last, ..)| *last);
        for (_, channel, device, ids) in due.into_iter().take(REPEAT_DEVICES) {
            let mut sent = Ok(Vec::new());
            for chunk in ids.chunks(MAX_RETRY_IDS).take(REPEAT_CHUNKS) {
                let request = Content::RetryRequest { channel_id: Some(channel.clone()), ids: chunk.to_vec() };
                sent = self.send_content(std::slice::from_ref(&device), &request).await;
                if sent.is_err() {
                    break;
                }
            }
            match sent {
                Ok(_) => {
                    self.resend.unsent.remove(&(channel.clone(), device.clone()));
                    let mark = accounts::RetryAsk { device: device.clone(), at_ms: now, scope: None };
                    self.acct.retry_asked.insert(again(&channel, &device), mark);
                }
                // It did not go: the step still counts as due, after a pause that grows.
                Err(e) => {
                    self.note_trouble("asking for messages again failed", why(&e), &device, ids.len());
                    let n = self.resend.unsent.get(&(channel.clone(), device.clone())).map_or(0, |(n, _)| n + 1);
                    self.resend.unsent.insert((channel, device), (n, Instant::now()));
                }
            }
        }
    }

    // ---- answering ----

    /// A request that is not answered: said in the log, never silently.
    pub(super) fn refuse_resend(&mut self, sender: &DeviceAddress, why: &'static str, ids: &[String]) {
        self.note_trouble("a request to send again was refused", why, sender, ids.len());
    }

    /// `e` kept a request from being answered. One that may pass is tried again.
    pub(super) fn resend_later(&mut self, sender: &DeviceAddress, channel_id: &str, ids: Vec<String>, tries: u32, e: &EngineError) {
        if passing(e) && tries < LATER_TRIES {
            self.resend_after(sender, channel_id, ids, tries + 1, Duration::from_secs(5 << tries), why(e));
        } else {
            self.note_trouble("a request to send again was dropped", why(e), sender, ids.len());
        }
    }

    /// Keep a request for later, together with what is already kept for that device and channel.
    pub(super) fn resend_after(&mut self, sender: &DeviceAddress, channel_id: &str, ids: Vec<String>, tries: u32, wait: Duration, why: &'static str) {
        let mut over = 0;
        if let Some(l) = self.resend.later.iter_mut().find(|l| &l.sender == sender && l.channel_id == channel_id) {
            let known: HashSet<String> = l.ids.iter().cloned().collect();
            for id in ids.into_iter().filter(|id| !known.contains(id)) {
                if l.ids.len() < LATER_IDS {
                    l.ids.push(id);
                } else {
                    over += 1;
                }
            }
            l.tries = l.tries.max(tries);
        } else if self.room_for_later(sender) {
            self.resend.later.push(Later { sender: sender.clone(), channel_id: channel_id.to_string(), ids, tries, at: Instant::now() + wait });
        } else {
            over = ids.len();
        }
        if over > 0 {
            self.note_trouble("a request to send again was dropped", why, sender, over);
        }
    }

    fn room_for_later(&self, sender: &DeviceAddress) -> bool {
        let later = &self.resend.later;
        later.len() < MAX_LATER
            && later.iter().filter(|l| &l.sender == sender).count() < LATER_PER_DEVICE
            && later.iter().filter(|l| l.sender.user_id == sender.user_id).count() < LATER_PER_USER
    }

    /// Why `sender` gets nothing for `channel_id`, as far as is known here without a lookup:
    /// asked before its request is counted, or takes a place among those kept for later.
    pub(super) fn may_not_ask(&self, sender: &DeviceAddress, channel_id: &str) -> Option<&'static str> {
        if self.user_id.as_deref() == Some(sender.user_id.as_str()) {
            return None;
        }
        let scope = format!("channel:{channel_id}");
        // (Which server a channel belongs to may not be known yet after a start.)
        let server = self.channel_servers.get(channel_id);
        let mut theirs = self.rosters.iter().filter(|(id, r)| server.is_none_or(|s| s == *id) && r.members.contains(&sender.user_id)).map(|(_, r)| r).peekable();
        if theirs.peek().is_none() {
            return Some("it belongs to nobody accepted here");
        }
        let shown = theirs.any(|r| r.cleared.get(&scope).is_some_and(|c| c.contains(sender)));
        (!shown).then_some("its arrival was not shown in that channel yet")
    }

    /// Count a request of `sender`; `true`: it is not answered at once.
    pub(super) fn asks_too_often(&mut self, sender: &DeviceAddress, channel_id: &str) -> bool {
        while self.resend.asked.front().is_some_and(|(at, ..)| at.elapsed() >= ASK_PAUSE) {
            self.resend.asked.pop_front();
        }
        let (mut user, mut all, mut here) = (0, 0, 0);
        for (_, d, c) in self.resend.asked.iter().filter(|(_, d, _)| d.user_id == sender.user_id) {
            user += 1;
            all += usize::from(d == sender);
            here += usize::from(d == sender && c == channel_id);
        }
        if user >= ASKS_PER_USER || all >= ASKS_PER_DEVICE || here >= ASKS_PER_CHANNEL {
            return true;
        }
        self.resend.asked.push_back((Instant::now(), sender.clone(), channel_id.to_string()));
        false
    }

    /// The requests kept by [`Engine::resend_later`] that are due.
    pub(super) async fn answer_later(&mut self) {
        if self.resend.later.is_empty() {
            return;
        }
        let now = Instant::now();
        let (due, rest) = std::mem::take(&mut self.resend.later).into_iter().partition(|l: &Later| l.at <= now);
        self.resend.later = rest;
        for l in due {
            self.answer_channel_request(&l.sender, l.channel_id, l.ids, l.tries).await;
        }
    }

    // ---- who was given our keys, and since when ----

    pub(super) fn key_ledger(&self) -> KeyLedger {
        let ours = |scope: &String| self.send_keys.contains_key(scope);
        KeyLedger {
            given: self.given.iter().filter(|(s, _)| ours(s)).map(|(s, d)| (s.clone(), d.clone())).collect(),
            stale: self.stale_scopes.iter().filter(|s| ours(s)).cloned().collect(),
            owed_since: self.owed_since.clone(),
            renew: self.renew.iter().filter(|s| ours(s)).cloned().collect(),
        }
    }

    pub(super) fn load_key_ledger(&mut self, ledger: Option<KeyLedger>) {
        let ledger = ledger.unwrap_or_else(|| self.ledger_of_an_earlier_build());
        self.given = ledger.given;
        self.stale_scopes = ledger.stale.into_iter().collect();
        self.owed_since = ledger.owed_since;
        self.renew = ledger.renew;
    }

    /// The last build to write this state kept no ledger (87 and before, also after going back
    /// to one). It forgot a device whose key it had to hand over again, but not that the device
    /// was keyed: all of those count. It also kept nothing about a hand-off whose answer was
    /// lost, nor a rotation that was due when it stopped, so nothing more is sealed under any of
    /// its keys: each rotates once, before the next message in its channel
    /// (`ensure_current_group_key`). Not all at once, and not where nothing is sent: receivers
    /// keep a limited number of keys of one sender (`MAX_RECV_KEYS_PER_SENDER`), and the oldest,
    /// which go first, are then the ones no longer used.
    fn ledger_of_an_earlier_build(&self) -> KeyLedger {
        let mut ledger = KeyLedger { renew: self.send_keys.keys().cloned().collect(), ..KeyLedger::default() };
        for (scope, key) in &self.send_keys {
            let prefix = format!("{scope}|");
            let keyed = self.acct.keyed_at.keys().filter_map(|k| DeviceAddress::parse(k.strip_prefix(&prefix)?));
            ledger.given.insert(scope.clone(), key.holders.iter().cloned().chain(keyed).collect());
        }
        ledger
    }

    /// Since when a device had our key for `scope`, or should have had it, is forgotten when it
    /// may not read there now.
    pub(super) fn forget_key_times(&mut self, server_id: &str, channel_id: &str, scope: &str, devices: &BTreeSet<DeviceAddress>, readers: &BTreeSet<String>) {
        let prefix = format!("{scope}|");
        let own = self.user_id.clone().unwrap_or_default();
        // (Before the first look at a skwod's members nobody is accepted, and nobody dropped.)
        let known = self.rosters.contains_key(server_id);
        let may_read = |d: &DeviceAddress| {
            devices.contains(d) && (!known || d.user_id == own || self.accepted_member(server_id, &d.user_id) || self.bot_gate(server_id, channel_id, d, readers))
        };
        let gone = |k: &&String| k.strip_prefix(&prefix).is_some_and(|n| !DeviceAddress::parse(n).is_some_and(|d| may_read(&d)));
        let keyed: Vec<String> = self.acct.keyed_at.keys().filter(gone).cloned().collect();
        // A key held back on purpose (a key change nobody accepted yet) is not one that got lost.
        let held = |k: &&String| k.strip_prefix(&prefix).and_then(DeviceAddress::parse).is_some_and(|d| !self.may_be_owed(&d));
        let owed: Vec<String> = self.owed_since.keys().filter(|k| gone(k) || held(k)).cloned().collect();
        for k in keyed {
            self.acct.keyed_at.remove(&k);
        }
        for k in owed {
            self.owed_since.remove(&k);
        }
    }

    fn may_be_owed(&self, device: &DeviceAddress) -> bool {
        self.accepts_device(device) && !self.contact_blocked(&device.user_id)
    }

    /// `need` are about to be handed the key of `scope`: whoever never had one waits from now on.
    pub(super) fn note_owed_since(&mut self, scope: &str, need: &[DeviceAddress]) {
        let now = now_ms() as i64;
        for d in need.iter().filter(|d| self.may_be_owed(d)).cloned().collect::<Vec<_>>() {
            if let Ok(name) = d.name() {
                let key = format!("{scope}|{name}");
                if !self.acct.keyed_at.contains_key(&key) {
                    self.owed_since.entry(key).or_insert(now);
                }
            }
        }
    }

    // ---- keys that did not arrive ----

    /// After a hand-off in `channel_id`: did it leave somebody out?
    pub(super) fn note_owed_key(&mut self, channel_id: &str, missed: bool) {
        if missed {
            self.resend.owed_keys.entry(channel_id.to_string()).or_insert((Instant::now(), 0));
        } else {
            self.resend.owed_keys.remove(channel_id);
        }
    }

    /// Hand a channel's key to whoever it did not reach, without waiting for the next message
    /// there. One channel a pass. (A bot checks all of its channels every 30 seconds anyway.)
    pub(super) async fn hand_over_owed_keys(&mut self) {
        if self.passive || self.bots.me.is_some() {
            return;
        }
        let due = self.resend.owed_keys.iter().find(|(_, (at, n))| *n < HAND_OFF_TRIES && at.elapsed() >= HAND_OFF_AGAIN).map(|(c, (_, n))| (c.clone(), *n));
        let Some((channel_id, n)) = due else { return };
        self.resend.owed_keys.insert(channel_id.clone(), (Instant::now(), n + 1));
        if let Ok(server_id) = self.channel_server(&channel_id).await {
            let _ = self.sync_channel_key(&channel_id, &server_id).await;
        }
    }

    /// Hand a channel key to `need`: one short second try for whoever it did not reach, before
    /// the message goes. Not where trying again at once cannot help (a refusal, a rate limit, a
    /// key on hold, a full mailbox) and not after a slow failure: the message would wait for a
    /// device that is away ([`SLOW_HAND_OFF`]).
    pub(super) async fn hand_off(&mut self, need: &[DeviceAddress], content: &Content) -> Result<Vec<DeviceAddress>, EngineError> {
        let started = Instant::now();
        let mut sent = self.send_content(need, content).await;
        let passing = match &sent {
            Ok(_) => true,
            Err(EngineError::Protocol(why)) => *why == NO_RECIPIENT,
            Err(e) => FailKind::of(e) == FailKind::Transport || matches!(e, EngineError::Client(ClientError::Status { status: 500..=599, .. })),
        };
        self.resend.retried.retain(|_, at| at.elapsed() < RETRY_EVERY);
        if passing && started.elapsed() < SLOW_HAND_OFF {
            let reached = sent.as_deref().unwrap_or_default();
            let missed: Vec<DeviceAddress> = need
                .iter()
                .filter(|d| !reached.contains(d) && !self.resend.retried.contains_key(d) && !self.full_mailboxes.contains_key(d))
                .filter(|d| self.accepts_device(d) && !self.contact_blocked(&d.user_id))
                .cloned()
                .collect();
            if !missed.is_empty() {
                tokio::time::sleep(RETRY_PAUSE).await;
                let second = self.send_content(&missed, content).await;
                let now_reached = second.as_deref().unwrap_or_default().to_vec();
                self.resend.retried.extend(missed.into_iter().filter(|d| !now_reached.contains(d)).map(|d| (d, Instant::now())));
                sent = match (sent, second) {
                    (Ok(mut first), _) => {
                        first.extend(now_reached);
                        Ok(first)
                    }
                    (Err(_), second) => second,
                };
            }
        }
        let reason = sent.as_ref().err().map_or("it did not take the key", why);
        let reached = sent.as_deref().unwrap_or_default().to_vec();
        for device in need.iter().filter(|d| !reached.contains(d)) {
            self.note_trouble("a channel key was not handed over", reason, device, 1);
        }
        sent
    }

    #[cfg(test)]
    pub(super) fn make_resend_due(&mut self) {
        self.resend.looked = None;
        for l in &mut self.resend.later {
            l.at = Instant::now();
        }
        for (at, _) in self.resend.owed_keys.values_mut() {
            *at = Instant::now() - HAND_OFF_AGAIN;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Six repeats for one row at the most, however often it is looked at and whatever restarts
    /// in between; one alone for a row that waited through several steps.
    #[test]
    fn a_row_is_asked_for_again_six_times_at_the_most() {
        let asked = 1_000_000;
        let (mut last, mut times) = (0, Vec::new());
        for minute in 0..(40 * 24 * 60) {
            let now = asked + minute * MIN;
            if repeat_due(asked, last, now) {
                last = now;
                times.push(minute);
            }
        }
        assert_eq!(times, [10, 60, 360, 1440, 4320, 10080]);
        let (late, mut n) = (asked + 2 * 24 * HOUR, 0);
        let mut last = 0;
        for _ in 0..5 {
            if repeat_due(asked, last, late) {
                (last, n) = (late, n + 1);
            }
        }
        assert_eq!(n, 1);
        assert!(!repeat_due(asked, 0, asked + SENT_RETENTION_MS + 1), "nobody holds it any more");
    }
}
