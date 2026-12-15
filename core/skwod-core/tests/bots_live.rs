//! Bots end to end (docs/BOTS.md), through the `SkwodClient` surface the apps and `skwod-bot`
//! use, against a REAL skwod-server process (`SKWOD_TEST_SERVER_BIN`, or a debug build of
//! `../../server`). Alice hosts and owns the skwod; Bob makes a bot; Carol is a member.
//!
//! The host turns bots on, the owner turns them on for the skwod, Bob (a plain member) creates
//! a bot scoped to `general`; `skwod-bot init` (the calls it makes) registers it with the setup
//! code; Bob's app checks its key and signs the approval; the bot pins Bob's device. The bot
//! reads Alice's message in `general` and replies, and every member reads the reply (labelled
//! from the verified approval). The bot is refused a channel Bob cannot read, by the host and
//! by every member's key handout. The owner turns bots off: the bot is refused everything.
//!
//! Skips gracefully if the server can't build.

use std::process::{Child, Command};
use std::sync::{Arc, Once};
use std::time::Duration;

use skwod_core::{Message, SkwodClient};
use skwod_sync::ApiClient;

static BUILD: Once = Once::new();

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

struct Server {
    join_code: Option<String>,
    child: Child,
    base: String,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start() -> Option<Server> {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server");
        return None;
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(server_bin())
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--admin-listen", "off", "--data"])
        .arg(dir.path().join("data"))
        .env_remove("SKWOD_OPEN_SIGNUP")
        .env("SKWOD_NO_P2P", "true")
        .env("SKWOD_BLOB_FREE_FLOOR_MB", "0")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn server");
    let (tx, rx) = std::sync::mpsc::channel();
    let out = child.stdout.take().expect("stdout");
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if let Some(code) = line.strip_prefix("Join code: ") {
                let _ = tx.send(code.trim().to_string());
            }
        }
    });
    let base = format!("http://127.0.0.1:{port}");
    let server = Server { join_code: rx.recv_timeout(Duration::from_secs(60)).ok(), child, base, _dir: dir };
    let http = reqwest::Client::new();
    for _ in 0..600 {
        if http.get(format!("{}/health", server.base)).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            return Some(server);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("server never became healthy");
}

fn key(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

async fn raw(base: &str, method: reqwest::Method, path: &str, token: &str, body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
    let mut req = reqwest::Client::new().request(method, format!("{base}{path}")).bearer_auth(token);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or(serde_json::Value::Null))
}

fn texts(msgs: &[Message]) -> Vec<String> {
    msgs.iter().filter(|m| !m.is_system).filter_map(|m| m.content.clone()).collect()
}

const READ: u32 = 128;
const SEND: u32 = 64;
const REACT: u32 = 512;

#[tokio::test(flavor = "multi_thread")]
async fn host_owner_member_bot_reads_replies_and_is_denied_what_its_creator_cannot_read() {
    let Some(server) = start().await else { return };
    let base = server.base.clone();
    let caches = tempfile::tempdir().unwrap();
    let path = |n: &str| caches.path().join(n).to_string_lossy().to_string();
    let signup = |name: &'static str, code: String| {
        let base = base.clone();
        async move { ApiClient::new(&base).signup_with_code(name, "password123", Some(&code)).await.unwrap_or_else(|e| panic!("signup {name}: {e}")) }
    };
    let a = signup("alice", server.join_code.clone().expect("a fresh instance prints its join code")).await;
    let pinned = skwod_core::fetch_server_identity(base.clone()).await.expect("identity").server_public;
    let client = |token: &str, file: &str, k: char| {
        let (base, token, file, pinned) = (base.clone(), token.to_string(), path(file), pinned.clone());
        async move {
            let c = SkwodClient::new(base, token);
            c.attach_cache(file, key(k)).await.unwrap();
            c.set_pinned_server_key(pinned).await.expect("pin the instance key");
            c
        }
    };
    let alice = client(&a.token, "alice.sqlite3", 'a').await;
    alice.register_device().await.expect("register alice");
    let space = alice.create_space("Crew".into(), "general".into()).await.expect("space");
    let server_id = space.server_id.clone();
    let general = space.channel_id.clone();
    let invite = || async { alice.invite_to_space(server_id.clone(), "code".into(), None).await.expect("invite") };
    let b = signup("bobby", invite().await).await;
    let c = signup("carol", invite().await).await;
    let join = |who: Arc<SkwodClient>, user_id: String| {
        let (alice, server_id) = (alice.clone(), server_id.clone());
        async move {
            who.register_device().await.expect("register");
            let invite = alice.invite_to_space(server_id.clone(), "code".into(), None).await.unwrap();
            assert!(who.join_by_code(invite).await.unwrap().pending);
            alice.approve_join_request(server_id.clone(), user_id.clone()).await.unwrap();
            alice.approve_member(server_id, user_id).await.unwrap();
        }
    };
    let bob = client(&b.token, "bob.sqlite3", 'b').await;
    join(bob.clone(), b.user_id.clone()).await;
    let carol = client(&c.token, "carol.sqlite3", 'c').await;
    join(carol.clone(), c.user_id.clone()).await;
    let members = [(&alice, &a.user_id), (&bob, &b.user_id), (&carol, &c.user_id)];
    for _ in 0..3 {
        for (cl, me) in members {
            let _ = cl.process_control_inbox(me.to_string()).await;
        }
    }

    // ---- the three switches ----
    let st = bob.bots_state(server_id.clone()).await.unwrap();
    assert!(st.host_supports && !st.host_enabled && !st.can_create, "{st:?}");
    assert!(bob.create_bot(server_id.clone(), "early_bot".into(), vec![general.clone()], READ | SEND).await.is_err(), "host off");
    alice.set_host_bots_enabled(true).await.expect("the host turns bots on");
    assert!(bob.set_bots_enabled(server_id.clone(), true).await.is_err(), "only the owner");
    assert!(bob.create_bot(server_id.clone(), "early_bot".into(), vec![general.clone()], READ | SEND).await.is_err(), "owner silent");
    alice.set_bots_enabled(server_id.clone(), true).await.expect("the owner turns bots on");
    let st = bob.bots_state(server_id.clone()).await.unwrap();
    assert!(st.host_enabled && st.skwod_enabled && st.can_create && !st.is_owner, "{st:?}");

    // ---- Bob (a member) creates a bot for `general` ----
    let setup = bob.create_bot(server_id.clone(), "echo_bot".into(), vec![general.clone()], READ | SEND | REACT).await.expect("create bot");
    assert_eq!(setup.code.len(), 19);
    // Nothing to approve before `skwod-bot init`.
    assert_eq!(bob.approve_bot(server_id.clone(), setup.bot_id.clone()).await.unwrap(), None);

    // ---- skwod-bot init, on the maker's machine ----
    let session = skwod_core::bot_register(&base, &setup.code).await.expect("register the bot");
    assert_eq!((session.user_id.as_str(), session.server_id.as_str(), session.creator_id.as_str()), (setup.bot_id.as_str(), server_id.as_str(), b.user_id.as_str()));
    assert!(skwod_core::bot_register(&base, &setup.code).await.is_err(), "a setup code is single use");
    let bot = client(&session.token, "bot.sqlite3", 'd').await;
    bot.register_device().await.expect("register the bot's device");
    bot.bot_send_key_proof(&server_id, &session.user_id, &setup.code).await.expect("key proof");
    assert!(!bot.bot_accept_creator(&setup.code).await.unwrap(), "not approved yet");

    // ---- Bob's app checks the key against the code and signs ----
    let fingerprint = bob.approve_bot(server_id.clone(), setup.bot_id.clone()).await.expect("approve").expect("registered");
    assert_eq!(fingerprint.len(), 29);
    assert!(bot.bot_accept_creator(&setup.code).await.expect("the bot pins its creator"));
    let me = bot.bot_self().await.unwrap();
    assert_eq!(me.creator_id, b.user_id);
    let all = [(&alice, &a.user_id), (&bob, &b.user_id), (&carol, &c.user_id), (&bot, &session.user_id)];
    let pump = || async {
        for _ in 0..3 {
            for (cl, me) in all {
                let _ = cl.process_control_inbox(me.to_string()).await;
            }
        }
    };
    pump().await;
    let (scope, perms) = bot.bot_scope().await.expect("scope");
    assert_eq!(scope, vec![general.clone()]);
    assert_eq!(perms, READ | SEND | REACT);
    for (cl, _) in members {
        let bots = cl.list_bots(server_id.clone()).await.unwrap();
        assert!(bots.iter().any(|x| x.bot_id == setup.bot_id && x.approved), "{bots:?}");
    }

    // ---- the bot reads a message in `general` and replies ----
    for (cl, me) in all {
        cl.sync_channel_membership(general.clone(), server_id.clone(), me.to_string()).await.expect("key general");
    }
    pump().await;
    alice.send_channel_message(general.clone(), "hello bot".into()).await.unwrap();
    pump().await;
    let seen = bot.fetch_channel_messages(general.clone(), session.user_id.clone()).await.unwrap();
    assert!(texts(&seen).contains(&"hello bot".to_string()), "{:?}", texts(&seen));
    // Bob's and Carol's apps wrote "Bob added the bot" before keying it.
    let rows = carol.fetch_channel_messages(general.clone(), c.user_id.clone()).await.unwrap();
    assert!(rows.iter().any(|m| m.is_system && m.content.as_deref().is_some_and(|t| t.contains("bot_added"))), "carol's channel shows the bot was added");
    bot.send_channel_message(general.clone(), "echo: hello bot".into()).await.expect("the bot replies");
    pump().await;
    for (cl, me) in members {
        let rows = cl.fetch_channel_messages(general.clone(), me.to_string()).await.unwrap();
        let reply = rows.iter().find(|m| m.content.as_deref() == Some("echo: hello bot")).unwrap_or_else(|| panic!("{me} reads the bot's reply: {:?}", texts(&rows)));
        assert_eq!(reply.author_id.as_deref(), Some(session.user_id.as_str()));
        assert!(cl.verified_bot_ids(server_id.clone()).await.contains(&session.user_id), "{me} labels it a bot");
    }

    // ---- the bot's session ends: it signs back in with its device key ----
    let (status, _) = raw(&base, reqwest::Method::POST, "/api/auth/logout", &session.token, None).await;
    assert!(status < 300, "logout {status}");
    assert_eq!(raw(&base, reqwest::Method::GET, "/api/auth/me", &session.token, None).await.0, 401);
    let fresh = bot.bot_relogin(&base).await.expect("the bot signs back in");
    bot.go_online(base.clone(), fresh.clone(), Some(pinned.clone())).await.expect("switch to the new session");
    alice.send_channel_message(general.clone(), "after relogin".into()).await.unwrap();
    pump().await;
    let seen = bot.fetch_channel_messages(general.clone(), session.user_id.clone()).await.unwrap();
    assert!(texts(&seen).contains(&"after relogin".to_string()), "{:?}", texts(&seen));
    let bot_token = fresh;

    // ---- a channel Bob cannot read ----
    let secret = alice.create_channel(server_id.clone(), "secret".into()).await.unwrap();
    let (status, res) = raw(&base, reqwest::Method::PUT, &format!("/api/channels/{secret}/overrides"), &a.token, Some(serde_json::json!({ "user_id": b.user_id, "allow": 0, "deny": READ }))).await;
    assert_eq!(status, 200, "{res}");
    // Bob cannot widen his bot to it: refused by his own app's host call.
    assert!(bob.update_bot(server_id.clone(), setup.bot_id.clone(), vec![general.clone(), secret.clone()], READ | SEND).await.is_err());
    for (cl, me) in [(&alice, &a.user_id), (&carol, &c.user_id)] {
        cl.sync_channel_membership(secret.clone(), server_id.clone(), me.to_string()).await.expect("key secret");
    }
    pump().await;
    alice.send_channel_message(secret.clone(), "not for bots".into()).await.unwrap();
    pump().await;
    // The host refuses the bot the channel…
    let (status, _) = raw(&base, reqwest::Method::GET, &format!("/api/channels/{secret}/messages"), &bot_token, None).await;
    assert_eq!(status, 403);
    let (_, devs) = raw(&base, reqwest::Method::GET, &format!("/api/e2ee/member-devices?server_id={server_id}&channel_id={secret}&need=read"), &a.token, None).await;
    assert!(!devs["devices"].as_array().unwrap().iter().any(|d| d["user_id"] == session.user_id.as_str()), "{devs}");
    // …and its app never got a key for it, nor shows anything from it.
    assert!(bot.fetch_channel_messages(secret.clone(), session.user_id.clone()).await.map(|m| texts(&m).is_empty()).unwrap_or(true));

    // ---- the owner turns bots off ----
    alice.set_bots_enabled(server_id.clone(), false).await.unwrap();
    let (status, _) = raw(&base, reqwest::Method::GET, &format!("/api/channels/{general}/messages"), &bot_token, None).await;
    assert_eq!(status, 403, "the bot is refused once the owner turns bots off");
    assert!(!bot.bots_state(server_id.clone()).await.map(|s| s.skwod_enabled).unwrap_or(false));
    // Members' next send rotates the key away from the bot (it holds no key under the new one).
    alice.send_channel_message(general.clone(), "after off".into()).await.unwrap();
    let st = bob.bots_state(server_id.clone()).await.unwrap();
    assert!(!st.skwod_enabled && !st.can_create);

    // ---- removal ----
    // The owner removes Bob's bot: with a signed statement every member's device keeps.
    alice.remove_bot(server_id.clone(), setup.bot_id.clone()).await.expect("the owner removes it");
    let (_, st) = raw(&base, reqwest::Method::GET, &format!("/api/servers/{server_id}/statements?kind=bot-removed"), &b.token, None).await;
    assert_eq!(st["statements"][0]["object"], setup.bot_id.as_str());
    assert!(bob.list_bots(server_id.clone()).await.unwrap().iter().all(|x| x.bot_id != setup.bot_id));
    let (status, _) = raw(&base, reqwest::Method::GET, "/api/auth/me", &bot_token, None).await;
    assert_eq!(status, 401, "a removed bot's session is gone");
    drop(server);
}
