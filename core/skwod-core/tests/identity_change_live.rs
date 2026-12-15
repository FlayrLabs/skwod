//! One contact re-installs (a fresh identity) and nobody else may notice: against a REAL
//! skwod-server, Alice (phone + Mac) is in a space with Bob and Carol and has a DM with each.
//! Bob erases his only device and installs again — a new identity, as a re-installed debug
//! build does. Then, with Bob unverified and with Bob verified on Alice's phone:
//!
//! - Alice's phone still reaches Carol (DM and channel) — before anyone accepts anything;
//! - Alice's Mac still reaches Carol, and Carol still reaches both of Alice's devices;
//! - Bob's new install's messages are held (or read once accepted), never shown as
//!   "couldn't decrypt";
//! - once Alice accepts Bob's new key, messages flow both ways again.
//!
//! Skips gracefully if the server can't build.

use std::process::{Child, Command};
use std::sync::{Arc, Once};
use std::time::Duration;

use skwod_core::{Message, SkwodClient};
use skwod_sync::ApiClient;

static BUILD: Once = Once::new();
const PASSWORD: &str = "password123";

fn server_manifest() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/Cargo.toml")
}
fn build_server() -> bool {
    if std::env::var_os("SKWOD_TEST_SERVER_BIN").is_some() {
        return true;
    }
    let mut ok = true;
    BUILD.call_once(|| {
        let status = Command::new("cargo").args(["build", "--quiet", "--bin", "skwod", "--manifest-path"]).arg(server_manifest()).status();
        ok = matches!(status, Ok(s) if s.success());
    });
    ok
}
fn server_bin() -> std::path::PathBuf {
    if let Some(bin) = std::env::var_os("SKWOD_TEST_SERVER_BIN") {
        return bin.into();
    }
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/target/debug/skwod")
}

struct ServerGuard {
    child: Child,
    _dir: tempfile::TempDir,
    base: String,
}
impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}


/// Verify `user` with the number that applies: the post-quantum one once there is one (the
/// classical number is refused then).
async fn verify_current(c: &SkwodClient, me: String, user: String) -> Result<(), skwod_core::CoreError> {
    match c.safety_number_v3(user.clone()).await? {
        Some(n) => c.verify_contact_v3(user, n).await,
        None => {
            let n = c.safety_number(me, user.clone(), String::new()).await?;
            c.verify_contact(user, n).await
        }
    }
}

async fn start() -> Option<ServerGuard> {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server");
        return None;
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let child = Command::new(server_bin())
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--data"])
        .arg(dir.path())
        .env("SKWOD_DEV_NO_OWNER", "1")
        .env("SKWOD_NO_P2P", "true")
        .env("SKWOD_BLOB_FREE_FLOOR_MB", "0")
        .spawn()
        .ok()?;
    let guard = ServerGuard { child, _dir: dir, base: format!("http://127.0.0.1:{port}") };
    let http = reqwest::Client::new();
    for _ in 0..600 {
        if http.get(format!("{}/health", guard.base)).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            return Some(guard);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("server never became healthy");
}

fn key(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

async fn install(server: &ServerGuard, caches: &tempfile::TempDir, user: &str, file: &str, k: char) -> Arc<SkwodClient> {
    let token = ApiClient::new(&server.base).login(user, PASSWORD).await.expect("login").token;
    let client = SkwodClient::new(server.base.clone(), token);
    client.attach_cache(caches.path().join(file).to_string_lossy().to_string(), key(k)).await.expect("attach");
    client
}

async fn settle(clients: &[(&Arc<SkwodClient>, &String)]) {
    for _ in 0..3 {
        for (c, me) in clients {
            let _ = c.process_control_inbox((*me).clone()).await;
        }
    }
}

fn written(rows: &[Message]) -> Vec<String> {
    rows.iter().filter(|m| !m.is_deleted && !m.is_system && !m.is_undecryptable).filter_map(|m| m.content.clone()).collect()
}
fn undecryptable(rows: &[Message]) -> usize {
    rows.iter().filter(|m| m.is_undecryptable).count()
}

async fn channel(c: &SkwodClient, channel: &str, me: &str) -> Vec<Message> {
    let _ = c.fetch_channel_messages(channel.into(), me.into()).await;
    c.history(format!("channel:{channel}")).await
}
async fn dm(c: &SkwodClient, convo: &str) -> Vec<Message> {
    let _ = c.sync_dms().await;
    c.history(format!("dm:{convo}")).await
}

struct World {
    server: ServerGuard,
    caches: tempfile::TempDir,
    alice: String,
    bob: String,
    carol: String,
    phone: Arc<SkwodClient>,
    mac: Arc<SkwodClient>,
    bobs: Arc<SkwodClient>,
    carols: Arc<SkwodClient>,
    server_id: String,
    channel: String,
    dm_bob: String,
    dm_carol: String,
    /// A group DM of Alice, Bob and Carol.
    group: String,
}

impl World {
    fn alices(&self) -> [(&Arc<SkwodClient>, &String); 2] {
        [(&self.phone, &self.alice), (&self.mac, &self.alice)]
    }
    async fn settle_all(&self) {
        settle(&[(&self.phone, &self.alice), (&self.mac, &self.alice), (&self.bobs, &self.bob), (&self.carols, &self.carol)]).await;
    }
}

async fn world() -> Option<World> {
    world_hosted(false).await
}

/// `bob_hosts`: Bob created the space and let Alice and Carol in (so every approval Alice's
/// devices hold for Carol was signed by Bob's old device); otherwise Alice's phone did.
async fn world_hosted(bob_hosts: bool) -> Option<World> {
    let server = start().await?;
    let caches = tempfile::tempdir().unwrap();
    let a = ApiClient::new(&server.base).signup("alice", PASSWORD).await.unwrap();
    let b = ApiClient::new(&server.base).signup("bobby", PASSWORD).await.unwrap();
    let c = ApiClient::new(&server.base).signup("carol", PASSWORD).await.unwrap();
    let phone = install(&server, &caches, "alice", "phone.sqlite3", 'a').await;
    let bobs = install(&server, &caches, "bobby", "bob.sqlite3", 'c').await;
    let host = if bob_hosts { bobs.clone() } else { phone.clone() };
    let host_dev = host.register_device().await.unwrap();
    let space = host.create_space("Crew".into(), "general".into()).await.unwrap();
    let join = |who: Arc<SkwodClient>, user_id: String| {
        let (host, server_id) = (host.clone(), space.server_id.clone());
        async move {
            let dev = who.register_device().await.expect("register");
            let invite = host.invite_to_space(server_id.clone(), "code".into(), None).await.unwrap();
            assert!(who.join_by_code(invite).await.unwrap().pending);
            host.approve_join_request(server_id.clone(), user_id.clone()).await.unwrap();
            host.approve_member(server_id, user_id).await.unwrap();
            dev
        }
    };
    let phone_dev = if bob_hosts {
        let dev = join(phone.clone(), a.user_id.clone()).await;
        settle(&[(&phone, &a.user_id), (&bobs, &b.user_id)]).await;
        dev
    } else {
        host_dev
    };
    let mac = install(&server, &caches, "alice", "mac.sqlite3", 'b').await;
    assert!(mac.register_device().await.is_err());
    let code = mac.begin_device_link().await.unwrap();
    assert!(phone.approve_device_link(code).await.unwrap());
    mac.complete_device_link().await.unwrap().expect("approved");
    settle(&[(&phone, &a.user_id), (&mac, &a.user_id)]).await;
    mac.request_provision(space.server_id.clone(), a.user_id.clone(), phone_dev.clone()).await.unwrap();
    settle(&[(&phone, &a.user_id), (&mac, &a.user_id)]).await;
    if !bob_hosts {
        let _ = join(bobs.clone(), b.user_id.clone()).await;
    }
    let carols = install(&server, &caches, "carol", "carol.sqlite3", 'd').await;
    let _ = join(carols.clone(), c.user_id.clone()).await;
    let mut w = World {
        server,
        caches,
        alice: a.user_id,
        bob: b.user_id,
        carol: c.user_id,
        phone,
        mac,
        bobs,
        carols,
        server_id: space.server_id,
        channel: space.channel_id,
        dm_bob: String::new(),
        dm_carol: String::new(),
        group: String::new(),
    };
    w.settle_all().await;
    for (c, me) in [(&w.phone, &w.alice), (&w.mac, &w.alice), (&w.bobs, &w.bob), (&w.carols, &w.carol)] {
        c.sync_channel_membership(w.channel.clone(), w.server_id.clone(), me.clone()).await.expect("key the channel");
    }
    w.settle_all().await;
    for (c, _) in [(&w.phone, &w.alice), (&w.mac, &w.alice), (&w.bobs, &w.bob), (&w.carols, &w.carol)] {
        assert!(c.channel_opened(w.server_id.clone(), w.channel.clone()).await);
    }
    w.dm_bob = w.bobs.open_dm(w.alice.clone()).await.unwrap();
    w.dm_carol = w.carols.open_dm(w.alice.clone()).await.unwrap();
    w.group = w.phone.open_group_dm(vec![w.bob.clone(), w.carol.clone()]).await.unwrap();
    w.phone.send_group_dm(w.group.clone(), vec![w.bob.clone(), w.carol.clone()], "alice: hi group".into()).await.unwrap();
    // Everyone has talked to everyone once.
    w.bobs.send_dm(w.dm_bob.clone(), w.alice.clone(), String::new(), "bob: hi alice".into()).await.unwrap();
    w.carols.send_dm(w.dm_carol.clone(), w.alice.clone(), String::new(), "carol: hi alice".into()).await.unwrap();
    w.settle_all().await;
    w.phone.send_dm(w.dm_bob.clone(), w.bob.clone(), String::new(), "alice: hi bob".into()).await.unwrap();
    w.phone.send_dm(w.dm_carol.clone(), w.carol.clone(), String::new(), "alice: hi carol".into()).await.unwrap();
    for (c, me, t) in [(&w.phone, &w.alice, "phone"), (&w.mac, &w.alice, "mac"), (&w.bobs, &w.bob, "bob"), (&w.carols, &w.carol, "carol")] {
        c.send_channel_message(w.channel.clone(), format!("{t}: hello channel")).await.unwrap();
        let _ = me;
    }
    w.settle_all().await;
    for (c, me) in [(&w.phone, &w.alice), (&w.mac, &w.alice), (&w.bobs, &w.bob), (&w.carols, &w.carol)] {
        let rows = channel(c, &w.channel, me).await;
        assert_eq!(written(&rows).iter().filter(|t| t.ends_with(": hello channel")).count(), 4, "everyone reads everyone first: {:?}", written(&rows));
    }
    Some(w)
}

/// Bob loses his install and starts over: a fresh install resets the account's devices with
/// his registration-lock PIN (one set over a week ago). A fresh identity on the same account —
/// what a re-installed build that kept nothing does.
async fn bob_reinstalls(w: &mut World, file: &str, k: char) {
    if w.bobs.set_registration_pin(Some("482913".into()), None).await.is_err() {
        w.bobs.set_registration_pin(Some("482913".into()), Some("482913".into())).await.expect("bob sets a PIN");
    }
    let status = Command::new("sqlite3")
        .arg(w.server._dir.path().join("skwod.db"))
        .arg("UPDATE e2ee_accounts SET pin_set_at = 1 WHERE pin_set_at IS NOT NULL")
        .status()
        .expect("sqlite3 (to age the PIN)");
    assert!(status.success());
    let fresh = install(&w.server, &w.caches, "bobby", file, k).await;
    fresh.reset_devices(Some("482913".into())).await.expect("a fresh identity on the same account");
    w.bobs = fresh;
}

/// What each of Alice's devices and Carol see after Alice's phone and Mac each send to Carol
/// (DM + channel), BEFORE anyone accepts Bob's new key. Returns failures as text.
async fn others_unaffected(w: &World, tag: &str, group: bool) -> Vec<String> {
    let mut failures = Vec::new();
    for (c, me) in w.alices() {
        let _ = c.process_control_inbox(me.clone()).await;
    }
    let mut sent = Vec::new();
    for (c, who) in [(&w.phone, "phone"), (&w.mac, "mac")] {
        let d = format!("{who} {tag}: dm to carol");
        if let Err(e) = c.send_dm(w.dm_carol.clone(), w.carol.clone(), String::new(), d.clone()).await {
            failures.push(format!("{who} DM to carol failed: {e:?}"));
        }
        let ch = format!("{who} {tag}: channel");
        if let Err(e) = c.send_channel_message(w.channel.clone(), ch.clone()).await {
            failures.push(format!("{who} channel send failed: {e:?}"));
        }
        // The app's path: through the outbox, as the composer sends.
        let q = format!("{who} {tag}: queued channel");
        c.queue_channel_message(w.channel.clone(), q.clone(), None, Vec::new(), Vec::new()).await.expect("queue");
        let report = c.flush_outbox().await;
        if report.failed + report.pending > 0 {
            failures.push(format!("{who} outbox: {report:?} {:?}", c.pending_sends(None).await));
        }
        sent.push((d, ch));
        if group {
            let g = format!("{who} {tag}: group");
            if let Err(e) = c.send_group_dm(w.group.clone(), vec![w.bob.clone(), w.carol.clone()], g.clone()).await {
                failures.push(format!("{who} group DM (bob + carol) failed: {e:?}"));
            }
            sent.push((g, q));
        } else {
            sent.push((String::new(), q));
        }
    }
    let cs = format!("carol {tag}: dm to alice");
    if let Err(e) = w.carols.send_dm(w.dm_carol.clone(), w.alice.clone(), String::new(), cs.clone()).await {
        failures.push(format!("carol DM to alice failed: {e:?}"));
    }
    let cch = format!("carol {tag}: channel");
    if let Err(e) = w.carols.send_channel_message(w.channel.clone(), cch.clone()).await {
        failures.push(format!("carol channel send failed: {e:?}"));
    }
    settle(&[(&w.phone, &w.alice), (&w.mac, &w.alice), (&w.carols, &w.carol)]).await;
    let mut carol_dm = written(&dm(&w.carols, &w.dm_carol).await);
    carol_dm.extend(written(&w.carols.history(format!("dm:{}", w.group)).await));
    let carol_ch = written(&channel(&w.carols, &w.channel, &w.carol).await);
    for (d, ch) in &sent {
        if !d.is_empty() && !carol_dm.contains(d) {
            failures.push(format!("carol did not get {d:?}"));
        }
        if !carol_ch.contains(ch) {
            failures.push(format!("carol did not get {ch:?}"));
        }
    }
    for ((c, me), who) in w.alices().into_iter().zip(["phone", "mac"]) {
        let d = dm(c, &w.dm_carol).await;
        let ch = channel(c, &w.channel, me).await;
        if !written(&d).contains(&cs) {
            failures.push(format!("{who} did not get carol's DM"));
        }
        if !written(&ch).contains(&cch) {
            failures.push(format!("{who} did not get carol's channel message"));
        }
        let other = if who == "phone" { "mac" } else { "phone" };
        if !written(&ch).contains(&format!("{other} {tag}: channel")) {
            failures.push(format!("{who} did not get {other}'s channel message"));
        }
    }
    failures
}

/// Bob's new install writes to Alice (DM + channel). Alice's devices must never show a
/// "couldn't decrypt" row for it.
async fn new_bob_writes(w: &World, tag: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let _ = w.bobs.sync_channel_membership(w.channel.clone(), w.server_id.clone(), w.bob.clone()).await;
    if let Err(e) = w.bobs.send_dm(w.dm_bob.clone(), w.alice.clone(), String::new(), format!("new bob {tag}: dm")).await {
        failures.push(format!("new bob's DM failed: {e:?}"));
    }
    if let Err(e) = w.bobs.send_channel_message(w.channel.clone(), format!("new bob {tag}: channel")).await {
        failures.push(format!("new bob's channel send failed: {e:?}"));
    }
    w.settle_all().await;
    for ((c, me), who) in w.alices().into_iter().zip(["phone", "mac"]) {
        let d = dm(c, &w.dm_bob).await;
        let ch = channel(c, &w.channel, me).await;
        if undecryptable(&d) + undecryptable(&ch) > 0 {
            failures.push(format!("{who} shows {} + {} 'couldn't decrypt' rows (dm + channel)", undecryptable(&d), undecryptable(&ch)));
        }
    }
    failures
}

/// Accept Bob's new key on `c` — when there is still something to accept there (a build that
/// shares accepts between siblings, feat/skwod-55-keyhold, may have taken it already).
async fn accept_bob(c: &SkwodClient, bob: &str) {
    let status = c.contact_status(bob.to_string()).await;
    if status.unvouched_devices == 0 && !status.sends_held {
        return;
    }
    c.accept_identity_change(bob.to_string(), String::new(), status.accept_fingerprint.clone()).await.expect("accept bob's new key");
}

async fn run(verified: bool, group: bool) -> Vec<String> {
    let Some(mut w) = world().await else { return Vec::new() };
    if verified {
        verify_current(&w.phone, w.alice.clone(), w.bob.clone()).await.expect("alice verifies bob on her phone");
    }
    bob_reinstalls(&mut w, "bob2.sqlite3", 'e').await;
    let mut out = Vec::new();
    out.extend(new_bob_writes(&w, "1").await.into_iter().map(|f| format!("before accept: {f}")));
    out.extend(others_unaffected(&w, "1", group).await.into_iter().map(|f| format!("before accept: {f}")));
    for (c, me) in w.alices() {
        println!("status on {me}: {:?}", c.contact_status(w.bob.clone()).await);
        println!("notices: {:?}", c.take_security_notices().await.iter().map(|n| (n.kind.clone(), n.user_id.clone(), n.was_verified)).collect::<Vec<_>>());
    }
    // Alice accepts on her phone only (as the owner did); the Mac is left as it was.
    accept_bob(&w.phone, &w.bob).await;
    w.settle_all().await;
    // The Mac takes the phone's accept (a sibling's `KeyDecision`) in its inbox pass and reads
    // the channel rows it held from new Bob then — before its channel is opened again.
    if !written(&w.mac.history(format!("channel:{}", w.channel)).await).contains(&"new bob 1: channel".to_string()) {
        out.push(format!("after the phone's accept: the Mac did not re-read new bob's held channel row (status {:?})", w.mac.contact_status(w.bob.clone()).await));
    }
    let to_bob = "alice after accept: dm to bob".to_string();
    if let Err(e) = w.phone.send_dm(w.dm_bob.clone(), w.bob.clone(), String::new(), to_bob.clone()).await {
        out.push(format!("after accept: phone DM to bob failed: {e:?}"));
    }
    // The Mac has not accepted. On this build an accept is per device (the Mac's banner asks
    // there too), so its DM to Bob is refused, typed; a build that shares accepts between
    // siblings sends it. Either way it is never a failure of anything else.
    match w.mac.send_dm(w.dm_bob.clone(), w.bob.clone(), String::new(), "mac before its own accept".into()).await {
        Ok(_) | Err(skwod_core::CoreError::IdentityChanged { .. }) => {}
        Err(e) => out.push(format!("after the phone's accept: mac DM to bob: {e:?}")),
    }
    w.settle_all().await;
    if !written(&dm(&w.bobs, &w.dm_bob).await).contains(&to_bob) {
        out.push("after accept: new bob did not get alice's DM".into());
    }
    // What new Bob wrote before the accept is read on the phone now: it was held, not lost.
    let rows = channel(&w.phone, &w.channel, &w.alice).await;
    if !written(&rows).contains(&"new bob 1: channel".to_string()) {
        out.push(format!("after accept: the phone never read new bob's channel message from before the accept ({} placeholders)", undecryptable(&rows)));
    }
    out.extend(new_bob_writes(&w, "2").await.into_iter().map(|f| format!("after accept: {f}")));
    out.extend(others_unaffected(&w, "2", group).await.into_iter().map(|f| format!("after accept: {f}")));
    // The Mac accepts too: everything new Bob wrote in the channel is read there as well.
    accept_bob(&w.mac, &w.bob).await;
    w.settle_all().await;
    let rows = channel(&w.mac, &w.channel, &w.alice).await;
    for t in ["new bob 1: channel", "new bob 2: channel"] {
        if !written(&rows).contains(&t.to_string()) {
            out.push(format!("after the Mac's accept: the Mac never read {t:?} ({} placeholders)", undecryptable(&rows)));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_contact_reinstalling_blocks_nobody_else() {
    let failures = run(false, false).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_contact_reinstalling_blocks_nobody_else() {
    let failures = run(true, false).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A GROUP direct message with one member whose new key is not accepted still reaches the
/// rest. On 0.54 every member is resolved before anyone is sent to (`content.rs`,
/// `send_dm_as` / `dm_fanout`: `dm_targets(..)?`), so ONE held member fails the message for
/// everyone. Fixed by `resolve_dm_targets` (feat/skwod-55-keyhold).
#[tokio::test(flavor = "multi_thread")]
async fn one_held_member_does_not_block_a_group_dm_to_the_rest() {
    let failures = run(false, true).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Alice keeps writing in the channel, through the outbox as the composer does, from the
/// moment Bob resets — before her devices have looked at anything — and again after a second
/// reset (a contact re-installing over and over). Carol, and Alice's other device, read every
/// message at once; nothing waits in Alice's outbox.
async fn keeps_sending(verified: bool, bob_hosts: bool) -> Vec<String> {
    let Some(mut w) = world_hosted(bob_hosts).await else { return Vec::new() };
    // Someone Carol will block mid-hold: that replaces her delivery key at once, so Alice's
    // next deposits to her are answered "gone" and re-fetched during the hold.
    let dave = ApiClient::new(&w.server.base).signup("dave", PASSWORD).await.unwrap().user_id;
    if verified {
        verify_current(&w.phone, w.alice.clone(), w.bob.clone()).await.unwrap();
        verify_current(&w.mac, w.alice.clone(), w.bob.clone()).await.unwrap();
    }
    let mut out = Vec::new();
    let mut sent = Vec::new();
    for (round, file, k) in [(1, "bob2.sqlite3", 'e'), (2, "bob3.sqlite3", 'f')] {
        bob_reinstalls(&mut w, file, k).await;
        // New Bob is in the channel at once (as an app does on launch).
        let _ = w.bobs.sync_channel_membership(w.channel.clone(), w.server_id.clone(), w.bob.clone()).await;
        if round == 1 {
            w.carols.block_user(dave.clone()).await.expect("carol blocks someone");
        }
        // Alice's devices look at the channel's members (the app does on open and every few
        // ticks): Bob's old device is gone, so each must start a NEW sender key and hand it out
        // while Bob's new device is held.
        for (c, who) in [(&w.phone, "phone"), (&w.mac, "mac")] {
            match c.sync_channel_membership(w.channel.clone(), w.server_id.clone(), w.alice.clone()).await {
                Ok(true) => {}
                // (After the second reset there is nothing to rotate: the device that went away
                // was held, and never had the key.)
                Ok(false) if round == 2 => {}
                Ok(false) => out.push(format!("{who}: no new sender key after reset {round}")),
                Err(e) => out.push(format!("{who}: channel membership after reset {round}: {e}")),
            }
        }
        for (c, who) in [(&w.phone, "phone"), (&w.mac, "mac")] {
            // First a DM to Bob himself (what the owner wrote first): it cannot go until his new
            // key is accepted, and it must not hold up anything queued behind it.
            c.queue_dm(w.dm_bob.clone(), vec![w.bob.clone()], format!("{who} to bob during reset {round}"), None, Vec::new()).await.unwrap();
            let _ = c.flush_outbox().await;
            for i in 0..3 {
                let t = format!("{who} during reset {round} #{i}");
                c.queue_channel_message(w.channel.clone(), t.clone(), None, Vec::new(), Vec::new()).await.unwrap();
                let _ = c.flush_outbox().await;
                let waiting: Vec<_> = c.pending_sends(None).await.into_iter().filter(|p| p.scope != format!("dm:{}", w.dm_bob)).collect();
                if !waiting.is_empty() {
                    out.push(format!("{t}: still queued {:?}", waiting.iter().map(|p| (&p.scope, &p.state, &p.error)).collect::<Vec<_>>()));
                }
                // A DM to Carol in between, as the owner might.
                if i == 1 {
                    let d = format!("{who} dm during reset {round}");
                    c.queue_dm(w.dm_carol.clone(), vec![w.carol.clone()], d.clone(), None, Vec::new()).await.unwrap();
                    let _ = c.flush_outbox().await;
                    if !c.pending_sends(Some(format!("dm:{}", w.dm_carol))).await.is_empty() {
                        out.push(format!("{d}: still queued"));
                    }
                }
                sent.push((who, t));
            }
        }
        // Carol reads right away (her app syncs on the realtime event).
        let carol = written(&channel(&w.carols, &w.channel, &w.carol).await);
        for (who, t) in &sent {
            if !carol.contains(t) {
                out.push(format!("carol did not read {t:?}"));
            }
            let other = if *who == "phone" { &w.mac } else { &w.phone };
            if !written(&channel(other, &w.channel, &w.alice).await).contains(t) {
                out.push(format!("alice's other device did not read {t:?}"));
            }
        }
        let carol_dm = written(&dm(&w.carols, &w.dm_carol).await);
        for who in ["phone", "mac"] {
            if !carol_dm.contains(&format!("{who} dm during reset {round}")) {
                out.push(format!("carol did not get {who}'s DM during reset {round}"));
            }
        }
        // And the new Bob, who has the channel keys only once Alice's devices accept him: not
        // a failure here — what matters is that nobody else waits for that.
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_keeps_sending_while_an_unverified_bob_resets_twice() {
    let failures = keeps_sending(false, false).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_keeps_sending_while_a_verified_bob_resets_twice() {
    let failures = keeps_sending(true, false).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The same with Bob as the space's host: everyone else was let in by his old device.
#[tokio::test(flavor = "multi_thread")]
async fn alice_keeps_sending_while_the_unverified_host_resets_twice() {
    let failures = keeps_sending(false, true).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_keeps_sending_while_the_verified_host_resets_twice() {
    let failures = keeps_sending(true, true).await;
    assert!(failures.is_empty(), "{failures:#?}");
}
