//! In-place upgrade interop, driven from outside (`tools/upgrade-interop.sh`): a server and
//! the device caches persist between processes, so one build sets the world up and another
//! build opens the SAME caches — exactly what an app update does to a device.
//!
//! `SKWOD_INTEROP_DIR` (caches + world.json + sent.jsonl), `SKWOD_INTEROP_BASE` (the server),
//! `SKWOD_INTEROP_PHASE` = `setup` | `round:<clients>` (comma list of a1,a2,b) | `damage` |
//! `heal` (`SKWOD_INTEROP_DB`: the server's database, to age a PIN), and
//! `SKWOD_INTEROP_ROUND` = a label for what is sent this round. Without them the test is skipped.

use std::path::PathBuf;

use skwod_core::{Message, SkwodClient};
use skwod_sync::ApiClient;

fn key(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

struct Env {
    dir: PathBuf,
    base: String,
    phase: String,
    round: String,
}

fn env() -> Option<Env> {
    Some(Env {
        dir: std::env::var_os("SKWOD_INTEROP_DIR")?.into(),
        base: std::env::var("SKWOD_INTEROP_BASE").ok()?,
        phase: std::env::var("SKWOD_INTEROP_PHASE").ok()?,
        round: std::env::var("SKWOD_INTEROP_ROUND").unwrap_or_default(),
    })
}

fn world(e: &Env) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(e.dir.join("world.json")).unwrap()).unwrap()
}

/// (name, cache file, cache key char, token key, user key)
const CLIENTS: [(&str, &str, char, &str, &str); 3] = [("a1", "a1.sqlite3", 'a', "a1_token", "alice"), ("a2", "a2.sqlite3", 'b', "a2_token", "alice"), ("b", "b.sqlite3", 'c', "b_token", "bob")];

async fn open(e: &Env, w: &serde_json::Value, name: &str) -> (std::sync::Arc<SkwodClient>, String) {
    let (_, file, k, tok, user) = CLIENTS.iter().find(|c| c.0 == name).unwrap();
    let c = SkwodClient::new(e.base.clone(), w[*tok].as_str().unwrap().to_string());
    assert!(c.attach_cache(e.dir.join(file).to_string_lossy().to_string(), key(*k)).await.unwrap(), "{name}: the state must load");
    c.set_pinned_server_key(w["pinned"].as_str().unwrap().to_string()).await.unwrap();
    (c, w[*user].as_str().unwrap().to_string())
}

async fn pump(clients: &[(std::sync::Arc<SkwodClient>, String)]) {
    for _ in 0..3 {
        for (c, me) in clients {
            let _ = c.process_control_inbox(me.clone()).await;
        }
    }
}

fn written(rows: &[Message]) -> Vec<String> {
    rows.iter().filter(|m| !m.is_deleted && !m.is_system && !m.is_undecryptable).filter_map(|m| m.content.clone()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn upgrade_interop_phase() {
    let Some(e) = env() else {
        eprintln!("SKIP: driven by tools/upgrade-interop.sh");
        return;
    };
    if e.phase == "setup" {
        return setup(&e).await;
    }
    if e.phase == "damage" {
        return damage(&e).await;
    }
    if e.phase == "heal" {
        return heal(&e).await;
    }
    let names: Vec<String> = e.phase.strip_prefix("round:").unwrap().split(',').map(str::to_string).collect();
    let w = world(&e);
    let (convo, channel, server_id) = (w["convo"].as_str().unwrap().to_string(), w["channel"].as_str().unwrap().to_string(), w["server_id"].as_str().unwrap().to_string());
    let mut clients = Vec::new();
    for n in &names {
        let (c, me) = open(&e, &w, n).await;
        // The app's start: where does this install stand, then everything a launch syncs.
        let state = c.device_state().await;
        println!("[{}] {n}: device_state={state:?} device={:?}", e.round, c.current_device_id().await);
        assert_eq!(c.current_device_id().await.as_deref(), w[format!("{n}_device")].as_str(), "{n}: same device row");
        let _ = c.list_devices().await;
        clients.push((c, me));
    }
    pump(&clients).await;
    let mut report = serde_json::Map::new();
    let mut failed = Vec::new();
    for (n, (c, me)) in names.iter().zip(&clients) {
        let _ = c.sync_dms().await;
        let dm = c.history(format!("dm:{convo}")).await;
        let ch = c.fetch_channel_messages(channel.clone(), me.clone()).await.unwrap_or_default();
        let notices: Vec<String> = c.take_security_notices().await.into_iter().map(|s| format!("{}:{}", s.kind, s.device_id)).collect();
        let dm_bad = dm.iter().filter(|m| m.is_undecryptable).count();
        let ch_bad = ch.iter().filter(|m| m.is_undecryptable).count();
        let (dm_seen, ch_seen) = (written(&dm), written(&ch));
        // Everything sent so far by anyone else that this device should have.
        let sent = std::fs::read_to_string(e.dir.join("sent.jsonl")).unwrap_or_default();
        let mut missing = Vec::new();
        for line in sent.lines() {
            let s: serde_json::Value = serde_json::from_str(line).unwrap();
            if s["by"] == n.as_str() {
                continue;
            }
            let seen = if s["where"] == "dm" { &dm_seen } else { &ch_seen };
            if !seen.iter().any(|t| t == s["text"].as_str().unwrap()) {
                missing.push(s["text"].as_str().unwrap().to_string());
            }
        }
        println!("[{}] {n}: dm undecryptable={dm_bad} channel undecryptable={ch_bad} missing={missing:?} notices={notices:?}", e.round);
        if dm_bad + ch_bad > 0 || !missing.is_empty() {
            failed.push(format!("{n}: dm undecryptable={dm_bad} channel undecryptable={ch_bad} missing={missing:?}"));
        }
        report.insert(n.clone(), serde_json::json!({ "missing": missing, "dm_bad": dm_bad, "ch_bad": ch_bad }));
    }
    // Then each sends: a DM to the other person (alice ↔ bob), and a channel message.
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(e.dir.join("sent.jsonl")).unwrap();
    for (n, (c, me)) in names.iter().zip(&clients) {
        let peer = if me == w["alice"].as_str().unwrap() { w["bob"].as_str().unwrap() } else { w["alice"].as_str().unwrap() };
        let _ = c.sync_channel_membership(channel.clone(), server_id.clone(), me.clone()).await;
        let dm_text = format!("dm from {n} in {}", e.round);
        let ch_text = format!("channel from {n} in {}", e.round);
        c.send_dm(convo.clone(), peer.to_string(), String::new(), dm_text.clone()).await.unwrap_or_else(|err| panic!("{n} send dm: {err}"));
        c.send_channel_message(channel.clone(), ch_text.clone()).await.unwrap_or_else(|err| panic!("{n} send channel: {err}"));
        use std::io::Write;
        writeln!(log, "{}", serde_json::json!({ "by": n, "where": "dm", "text": dm_text })).unwrap();
        writeln!(log, "{}", serde_json::json!({ "by": n, "where": "channel", "text": ch_text })).unwrap();
    }
    pump(&clients).await;
    std::fs::write(e.dir.join(format!("report-{}.json", e.round)), serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    assert!(failed.is_empty(), "round {}: {failed:?}", e.round);
}

async fn setup(e: &Env) {
    std::fs::create_dir_all(&e.dir).unwrap();
    let base = e.base.clone();
    let a = ApiClient::new(&base).signup("alice", "password123").await.expect("signup alice");
    let b = ApiClient::new(&base).signup("bobby", "password123").await.expect("signup bob");
    let pinned = skwod_core::fetch_server_identity(base.clone()).await.expect("identity").server_public;
    let path = |n: &str| e.dir.join(n).to_string_lossy().to_string();
    let client = |token: String, file: &str, k: char| {
        let (base, file, pinned) = (base.clone(), path(file), pinned.clone());
        async move {
            let c = SkwodClient::new(base, token);
            c.attach_cache(file, key(k)).await.unwrap();
            c.set_pinned_server_key(pinned).await.unwrap();
            c
        }
    };
    let a1 = client(a.token.clone(), "a1.sqlite3", 'a').await;
    let a1_dev = a1.register_device().await.expect("register a1");
    let space = a1.create_space("Crew".into(), "general".into()).await.expect("space");
    let a2_token = ApiClient::new(&base).login("alice", "password123").await.unwrap().token;
    let a2 = client(a2_token.clone(), "a2.sqlite3", 'b').await;
    assert!(a2.register_device().await.is_err());
    let code = a2.begin_device_link().await.unwrap();
    assert!(a1.approve_device_link(code).await.unwrap());
    let a2_dev = a2.complete_device_link().await.unwrap().expect("approved");
    a1.process_control_inbox(a.user_id.clone()).await.unwrap();
    a2.process_control_inbox(a.user_id.clone()).await.unwrap();
    a2.request_provision(space.server_id.clone(), a.user_id.clone(), a1_dev.clone()).await.unwrap();
    for _ in 0..2 {
        let _ = a1.process_control_inbox(a.user_id.clone()).await;
        let _ = a2.process_control_inbox(a.user_id.clone()).await;
    }
    let bc = client(b.token.clone(), "b.sqlite3", 'c').await;
    let b_dev = bc.register_device().await.expect("register b");
    let invite = a1.invite_to_space(space.server_id.clone(), "code".into(), None).await.unwrap();
    assert!(bc.join_by_code(invite).await.unwrap().pending);
    a1.approve_join_request(space.server_id.clone(), b.user_id.clone()).await.unwrap();
    a1.approve_member(space.server_id.clone(), b.user_id.clone()).await.unwrap();
    let all = [(a1.clone(), a.user_id.clone()), (a2.clone(), a.user_id.clone()), (bc.clone(), b.user_id.clone())];
    pump(&all).await;
    for (c, me) in &all {
        c.sync_channel_membership(space.channel_id.clone(), space.server_id.clone(), me.clone()).await.expect("key channel");
    }
    pump(&all).await;
    for (c, _) in &all {
        assert!(c.channel_opened(space.server_id.clone(), space.channel_id.clone()).await);
    }
    let convo = bc.open_dm(a.user_id.clone()).await.unwrap();
    let w = serde_json::json!({
        "alice": a.user_id, "bob": b.user_id, "a1_token": a.token, "a2_token": a2_token, "b_token": b.token,
        "a1_device": a1_dev, "a2_device": a2_dev, "b_device": b_dev, "pinned": pinned,
        "convo": convo, "channel": space.channel_id, "server_id": space.server_id,
    });
    std::fs::write(e.dir.join("world.json"), serde_json::to_vec_pretty(&w).unwrap()).unwrap();
}

/// On the OLD build: Bob loses everything and resets his devices (a fresh identity) and writes
/// in the channel from the new install. A1 reads the channel: on a build before the fix that
/// is a "couldn't decrypt — asking bob to resend" row that never resolves (it is printed; the
/// heal phase decides).
async fn damage(e: &Env) {
    let mut w = world(e);
    let (channel, server_id) = (w["channel"].as_str().unwrap().to_string(), w["server_id"].as_str().unwrap().to_string());
    let (b, bob) = open(e, &w, "b").await;
    b.set_registration_pin(Some("482913".into()), None).await.expect("bob sets a PIN");
    let db = std::env::var("SKWOD_INTEROP_DB").expect("SKWOD_INTEROP_DB");
    assert!(std::process::Command::new("sqlite3").arg(&db).arg("UPDATE e2ee_accounts SET pin_set_at = 1 WHERE pin_set_at IS NOT NULL").status().unwrap().success());
    let token = ApiClient::new(&e.base).login("bobby", "password123").await.unwrap().token;
    let b2 = SkwodClient::new(e.base.clone(), token.clone());
    b2.attach_cache(e.dir.join("b2.sqlite3").to_string_lossy().to_string(), key('d')).await.unwrap();
    b2.set_pinned_server_key(w["pinned"].as_str().unwrap().to_string()).await.unwrap();
    b2.reset_devices(Some("482913".into())).await.expect("bob starts over");
    let _ = b2.process_control_inbox(bob.clone()).await;
    let _ = b2.sync_channel_membership(channel.clone(), server_id.clone(), bob.clone()).await;
    b2.send_channel_message(channel.clone(), "bob after his reset".into()).await.expect("new bob writes");
    let (a1, alice) = open(e, &w, "a1").await;
    for _ in 0..2 {
        let _ = a1.process_control_inbox(alice.clone()).await;
        let _ = b2.process_control_inbox(bob.clone()).await;
    }
    let rows = a1.fetch_channel_messages(channel, alice).await.unwrap_or_default();
    println!("[damage] a1 after bob's reset: undecryptable={} read={}", rows.iter().filter(|m| m.is_undecryptable).count(), written(&rows).contains(&"bob after his reset".to_string()));
    w["b_token"] = token.into();
    w["b_device"] = b2.current_device_id().await.into();
    std::fs::write(e.dir.join("world.json"), serde_json::to_vec_pretty(&w).unwrap()).unwrap();
}

/// On the NEW build, A1's same cache (upgraded in place): accept Bob's new key; the channel row
/// new Bob wrote is read and replaces any placeholder an older build left for it.
async fn heal(e: &Env) {
    let w = world(e);
    let channel = w["channel"].as_str().unwrap().to_string();
    let (a1, alice) = open(e, &w, "a1").await;
    let bob = w["bob"].as_str().unwrap().to_string();
    let _ = a1.process_control_inbox(alice.clone()).await;
    let before = a1.fetch_channel_messages(channel.clone(), alice.clone()).await.unwrap_or_default();
    let status = a1.contact_status(bob.clone()).await;
    a1.accept_identity_change(bob, String::new(), status.accept_fingerprint).await.expect("alice accepts bob's new key");
    let _ = a1.process_control_inbox(alice.clone()).await;
    let after = a1.fetch_channel_messages(channel, alice).await.unwrap_or_default();
    let bad = after.iter().filter(|m| m.is_undecryptable).count();
    println!(
        "[heal] a1 before accept: undecryptable={}; after: undecryptable={bad} read={}",
        before.iter().filter(|m| m.is_undecryptable).count(),
        written(&after).contains(&"bob after his reset".to_string())
    );
    assert_eq!(bad, 0, "no placeholder is left");
    assert!(written(&after).contains(&"bob after his reset".to_string()), "what new bob wrote is read");
}
