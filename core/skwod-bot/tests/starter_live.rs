//! The `skwod-bot` program and its starters, end to end against a REAL skwod-server process
//! (`SKWOD_TEST_SERVER_BIN`, or a debug build of `../../server`): a member's app creates a bot,
//! `skwod-bot init` registers it (code and passphrase from the environment), the app approves it,
//! and `skwod-bot run -- python3 examples/python/echo.py` (then the JavaScript starter, if Node is
//! installed) answers a message in the bot's channel. Skips if the server can't build, but not in CI.

#[path = "../../skwod-core/tests/ports/mod.rs"]
mod ports;

use std::process::{Child, Command};
use std::sync::OnceLock;
use std::time::Duration;

use skwod_core::cards::{bot_message, BotMessage, BotPress};
use skwod_core::SkwodClient;
use skwod_sync::ApiClient;

static BUILD: OnceLock<bool> = OnceLock::new();

fn server_manifest() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/Cargo.toml")
}
fn build_server() -> bool {
    if std::env::var_os("SKWOD_TEST_SERVER_BIN").is_some() {
        return true;
    }
    // (Both tests get the answer, not only the one that built it.)
    *BUILD.get_or_init(|| {
        let status = Command::new("cargo").args(["build", "--quiet", "--bin", "skwod", "--manifest-path"]).arg(server_manifest()).status();
        matches!(status, Ok(s) if s.success())
    })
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

async fn start(p2p: bool) -> Option<Server> {
    if !build_server() {
        assert!(std::env::var_os("CI").is_none(), "could not build skwod-server, and in CI this test must not be skipped");
        eprintln!("SKIP: could not build skwod-server");
        return None;
    }
    let port = ports::free_port();
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(server_bin());
    command
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--admin-listen", "off", "--data"])
        .arg(dir.path().join("data"))
        .env_remove("SKWOD_OPEN_SIGNUP")
        .env("SKWOD_BLOB_FREE_FLOOR_MB", "0")
        .stdout(std::process::Stdio::piped());
    if !p2p {
        command.env("SKWOD_NO_P2P", "true");
    }
    let mut child = command.spawn().expect("spawn server");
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


const PASS: &str = "correct horse battery staple";

async fn wait_for(client: &SkwodClient, channel: &str, me: &str, text: &str) -> bool {
    for _ in 0..90 {
        let _ = client.process_control_inbox(me.to_string()).await;
        if let Ok(rows) = client.fetch_channel_messages(channel.to_string(), me.to_string()).await {
            if rows.iter().any(|m| m.content.as_deref() == Some(text)) {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    false
}

/// Start `skwod-bot run` and wait until it has handed its program `event`. After `ready` it has read its
/// scope and given out its key, and what was in its channels by then is history to it. A message
/// sent any earlier is never answered, however long one waits (a fixed pause was too short on a
/// busy machine). The trace is passed on to our own stderr.
async fn run_until(mut command: Command, event: &str) -> Child {
    let mut run = command.env("SKWOD_BOT_TRACE", "1").stderr(std::process::Stdio::piped()).spawn().expect("skwod-bot run");
    let err = run.stderr.take().expect("stderr");
    let wanted = format!("skwod-bot -> {event} ");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
            eprintln!("{line}");
            if line.starts_with(&wanted) {
                let _ = tx.send(());
            }
        }
    });
    let ready = tokio::time::timeout(Duration::from_secs(120), rx.recv()).await;
    if !matches!(ready, Ok(Some(()))) {
        let _ = run.kill();
        let _ = run.wait();
        panic!("skwod-bot was not ready within two minutes, or ended");
    }
    run
}

#[tokio::test(flavor = "multi_thread")]
async fn the_starters_echo_through_skwod_bot() {
    starters_echo(false).await;
}

/// The same, with the bot dialing the server peer-to-peer by its key. Needs the internet (the
/// DHT, or n0's relays), so it runs only when asked for.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the internet"]
async fn the_starters_echo_over_p2p() {
    starters_echo(true).await;
}

async fn starters_echo(p2p: bool) {
    let Some(server) = start(p2p).await else { return };
    let base = server.base.clone();
    let caches = tempfile::tempdir().unwrap();
    let path = |n: &str| caches.path().join(n).to_string_lossy().to_string();
    let signup = |name: &'static str, code: String| {
        let base = base.clone();
        async move { ApiClient::new(&base).signup_with_code(name, "password123", Some(&code)).await.unwrap_or_else(|e| panic!("signup {name}: {e}")) }
    };
    let a = signup("alice", server.join_code.clone().unwrap()).await;
    let pinned = skwod_core::fetch_server_identity(base.clone()).await.unwrap().server_public;
    let client = |token: &str, file: &str, k: char| {
        let (base, token, file, pinned) = (base.clone(), token.to_string(), path(file), pinned.clone());
        async move {
            let c = SkwodClient::new(base, token);
            c.attach_cache(file, std::iter::repeat_n(k, 64).collect()).await.unwrap();
            c.set_pinned_server_key(pinned).await.unwrap();
            c
        }
    };
    let alice = client(&a.token, "alice.sqlite3", 'a').await;
    alice.register_device().await.unwrap();
    let space = alice.create_space("Crew".into(), "general".into()).await.unwrap();
    let (server_id, general) = (space.server_id.clone(), space.channel_id.clone());
    let invite = alice.invite_to_space(server_id.clone(), "code".into(), None).await.unwrap();
    let b = signup("bobby", invite).await;
    let bob = client(&b.token, "bob.sqlite3", 'b').await;
    bob.register_device().await.unwrap();
    let invite = alice.invite_to_space(server_id.clone(), "code".into(), None).await.unwrap();
    assert!(bob.join_by_code(invite).await.unwrap().pending);
    alice.approve_join_request(server_id.clone(), b.user_id.clone()).await.unwrap();
    alice.approve_member(server_id.clone(), b.user_id.clone()).await.unwrap();
    for _ in 0..3 {
        let _ = alice.process_control_inbox(a.user_id.clone()).await;
        let _ = bob.process_control_inbox(b.user_id.clone()).await;
    }
    alice.set_host_bots_enabled(true).await.unwrap();
    alice.set_bots_enabled(server_id.clone(), true).await.unwrap();
    let setup = bob.create_bot(server_id.clone(), "echo_bot".into(), vec![general.clone()], 128 | 64).await.unwrap();

    let address = if p2p {
        let mut found = None;
        for _ in 0..60 {
            if let Ok(Some(i)) = alice.instance_p2p().await {
                found = Some(i.node_id);
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        // As a link with a join code: only the key may be kept.
        format!("skwod://join/{}#SKWD-AB12-CD34", found.expect("the server's key"))
    } else {
        base.clone()
    };

    // skwod-bot init, with the code and the passphrase in the environment (never argv).
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_skwod-bot");
    let mut init = Command::new(bin)
        .args(["init", "--server", &address, "--dir"])
        .arg(dir.path())
        .args(["--passphrase-env", "SKWOD_BOT_PASSPHRASE", "--code-env", "SKWOD_BOT_CODE"])
        .env("SKWOD_BOT_PASSPHRASE", PASS)
        .env("SKWOD_BOT_CODE", &setup.code)
        .spawn()
        .expect("skwod-bot init");
    let mut approved = None;
    for _ in 0..120 {
        if let Ok(Some(fp)) = bob.approve_bot(server_id.clone(), setup.bot_id.clone()).await {
            approved = Some(fp);
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(approved.is_some(), "the app approved the bot");
    let status = tokio::task::spawn_blocking(move || init.wait()).await.unwrap().unwrap();
    assert!(status.success(), "init finished: {status}");
    // Nothing secret is stored in the clear.
    let config = std::fs::read_to_string(dir.path().join("bot.json")).unwrap();
    assert!(!config.contains(&setup.code));
    assert!(!config.contains("SKWD-"));
    assert_eq!(config.contains("skwod://join/"), p2p);
    let sealed = std::fs::read(dir.path().join("session.sealed")).unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("token"));
    // A wrong passphrase opens nothing.
    let wrong = Command::new(bin).args(["run", "--dir"]).arg(dir.path()).args(["--passphrase-env", "P", "--", "true"]).env("P", "a different passphrase").output().unwrap();
    assert!(!wrong.status.success());

    // The program never gets the passphrase, whatever variable it came from.
    let probe = dir.path().join("env-probe.txt");
    let mut run = Command::new(bin)
        .args(["run", "--dir"])
        .arg(dir.path())
        .args(["--passphrase-env", "MY_OWN_PASS", "--", "python3", "-c", "import os,sys; open(sys.argv[1],'w').write('leak' if 'MY_OWN_PASS' in os.environ or any('correct horse' in v for v in os.environ.values()) else 'clean')"])
        .arg(&probe)
        .env("MY_OWN_PASS", PASS)
        .spawn()
        .unwrap();
    for _ in 0..240 {
        if probe.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let _ = run.kill();
    let _ = run.wait();
    assert_eq!(std::fs::read_to_string(&probe).unwrap_or_default(), "clean", "the passphrase never reaches the program");

    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut starters: Vec<(&str, Vec<String>)> = vec![("python", vec!["python3".into(), examples.join("python/echo.py").to_string_lossy().into_owned()])];
    if Command::new("node").arg("--version").output().is_ok_and(|o| o.status.success()) {
        starters.push(("javascript", vec!["node".into(), examples.join("js/echo.mjs").to_string_lossy().into_owned()]));
    } else {
        eprintln!("SKIP the JavaScript starter: node is not installed");
    }
    for (lang, program) in starters {
        let mut run = Command::new(bin);
        run.args(["run", "--dir"]).arg(dir.path()).args(["--passphrase-env", "SKWOD_BOT_PASSPHRASE", "--"]).args(&program);
        run.env("SKWOD_BOT_PASSPHRASE", PASS);
        let mut run = run_until(run, "ready").await;
        alice.sync_channel_membership(general.clone(), server_id.clone(), a.user_id.clone()).await.unwrap();
        let text = format!("hello {lang}");
        alice.send_channel_message(general.clone(), text.clone()).await.unwrap();
        let answered = wait_for(&alice, &general, &a.user_id, &format!("echo: {text}")).await;
        let plain = forged_echo_is_plain(&alice, &general, &a.user_id, &setup.bot_id, lang).await;
        let _ = run.kill();
        let _ = run.wait();
        assert!(answered, "the {lang} starter answered through skwod-bot");
        assert!(plain, "a member's buttons are not repeated by the {lang} starter");
    }
    if !p2p {
        files_are_metadata_and_downloads_are_asked_for(std::path::Path::new(bin), dir.path(), &general, (&alice, &a.user_id)).await;
        bob.update_bot(server_id.clone(), setup.bot_id.clone(), vec![general.clone()], 128 | 64 | 256).await.unwrap();
        cards_and_presses(&server, dir.path(), &server_id, &general, &setup.bot_id, (&alice, &a.user_id, &a.token), (&bob, &b.user_id)).await;
    }
    drop(server);
}

/// Build 78: a member's file reaches the bot's program as metadata only (never its key, digest
/// or blob id); the program asks for it with `download`, and skwod-bot fetches, verifies and
/// decrypts it into the directory the program named.
async fn files_are_metadata_and_downloads_are_asked_for(bin: &std::path::Path, bot_dir: &std::path::Path, channel: &str, member: (&SkwodClient, &str)) {
    use base64::Engine as _;
    let (alice, me) = member;
    let work = tempfile::tempdir().unwrap();
    let saved = work.path().join("saved");
    std::fs::create_dir_all(&saved).unwrap();
    let log = work.path().join("events.log");
    let program = work.path().join("fetcher.py");
    std::fs::write(
        &program,
        r#"import json, sys
log = open(sys.argv[1], "a")
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
asked = {}
for line in sys.stdin:
    log.write(line); log.flush()
    ev = json.loads(line)
    if ev.get("type") == "message" and ev.get("attachment"):
        asked["d1"] = (ev["channel"], ev["id"], ev["attachment"])
        send({"type": "download", "id": "d1", "channel": ev["channel"], "message_id": ev["id"], "to": sys.argv[2]})
        send({"type": "download", "id": "d2", "channel": ev["channel"], "message_id": ev["id"], "to": sys.argv[3]})
    elif ev.get("type") == "ok" and ev.get("id") == "d1":
        ch, mid, meta = asked["d1"]
        data = open(ev["path"]).read()
        send({"type": "send", "id": "s1", "channel": ch, "text": "saved %s %s %d %s" % (meta["name"], meta.get("caption", ""), meta["size"], data)})
    elif ev.get("type") == "error" and ev.get("id") == "d2":
        ch, mid, meta = asked["d1"]
        send({"type": "send", "id": "s2", "channel": ch, "text": "refused: " + ev.get("error", "")})
"#,
    )
    .unwrap();
    let mut run = Command::new(bin);
    run.args(["run", "--dir"]).arg(bot_dir).args(["--passphrase-env", "SKWOD_BOT_PASSPHRASE", "--", "python3"]);
    run.arg(&program).arg(&log).arg(&saved).arg(bot_dir).env("SKWOD_BOT_PASSPHRASE", PASS);
    let mut run = run_until(run, "ready").await;
    // Alice sends a file, as the apps do.
    let src = work.path().join("note.txt");
    let content = "hello file 42";
    std::fs::write(&src, content).unwrap();
    let up = alice.prepare_upload(src.to_string_lossy().into_owned(), work.path().join("up").to_string_lossy().into_owned(), false).await.unwrap();
    let blob = alice.finish_upload(up.upload_id.clone()).await.unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let (key, digest) = (b64.encode(&up.key), b64.encode(&up.digest));
    let body = format!(
        "\u{2}skwod/attach|{}",
        serde_json::json!({ "name": "note.txt", "mime": "text/plain", "size": up.plaintext_len, "kind": "file", "blobId": blob, "keyB64": key, "digestB64": digest, "caption": "the notes" })
    );
    alice.send_channel_message_with(channel.to_string(), body, None, vec![blob.clone()]).await.unwrap();
    let fetched = wait_for(alice, channel, me, &format!("saved note.txt the notes {} {content}", content.len())).await;
    let refused = wait_for(alice, channel, me, "refused: that is in the bot's own directory (its keys are there)").await;
    let _ = run.kill();
    let _ = run.wait();
    let events = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(fetched, "the program downloaded the file through skwod-bot; it saw: {events}");
    assert!(refused, "a download into the bot's own directory was not refused");
    assert_eq!(std::fs::read_to_string(saved.join("note.txt")).unwrap(), content);
    for secret in [key.as_str(), digest.as_str(), blob.as_str(), "keyB64", "skwod/attach"] {
        assert!(!events.contains(secret), "{secret} reached the bot's program");
    }
    assert!(events.contains("\"attachment\""), "no attachment metadata: {events}");
}

/// A member posts buttons of their own; the echo bot repeats the words and nothing else.
async fn forged_echo_is_plain(client: &SkwodClient, channel: &str, me: &str, bot: &str, lang: &str) -> bool {
    let m = BotMessage {
        rev: "r1".into(),
        rows: vec![skwod_core::cards::BotRow { buttons: vec![skwod_core::cards::BotButton { id: "x".into(), label: "Click".into(), style: "danger".into(), ..Default::default() }], select: None }],
        ..Default::default()
    };
    let words = format!("forged {lang}");
    client.send_channel_message(channel.to_string(), skwod_core::cards::encode_bot_message(&words, &m).unwrap()).await.unwrap();
    for _ in 0..30 {
        let _ = client.process_control_inbox(me.to_string()).await;
        let rows = client.fetch_channel_messages(channel.to_string(), me.to_string()).await.unwrap();
        if let Some(t) = rows.into_iter().filter(|r| r.author_id.as_deref() == Some(bot)).find_map(|r| r.content.filter(|t| t.contains(&words))) {
            return t == format!("echo: {words}") && bot_message(t).is_none();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    false
}

/// The newest message of the bot that carries cards: its id and what is on it.
async fn card_of(client: &SkwodClient, channel: &str, me: &str, bot: &str, want: impl Fn(&BotMessage) -> bool) -> Option<(String, BotMessage)> {
    for _ in 0..60 {
        let _ = client.process_control_inbox(me.to_string()).await;
        if let Ok(rows) = client.fetch_channel_messages(channel.to_string(), me.to_string()).await {
            let found = rows.iter().rev().filter(|m| m.author_id.as_deref() == Some(bot)).find_map(|m| Some((m.message_id.clone(), bot_message(m.content.clone()?)?)));
            if let Some(f) = found.filter(|f| want(&f.1)) {
                return Some(f);
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    None
}

/// Cards, buttons and files end to end: what a press does, and every press that must do nothing.
async fn cards_and_presses(server: &Server, dir: &std::path::Path, server_id: &str, general: &str, bot: &str, alice: (&SkwodClient, &str, &str), bob: (&SkwodClient, &str)) {
    let ((alice, alice_id, alice_token), (bob, bob_id)) = (alice, bob);
    let files = tempfile::tempdir().unwrap();
    let (chart, log) = (files.path().join("chart.png"), files.path().join("presses.txt"));
    image::DynamicImage::new_rgb8(640, 360).save(&chart).unwrap();
    let presses = || std::fs::read_to_string(&log).unwrap_or_default().lines().map(str::to_string).collect::<Vec<_>>();
    let pause = |s: u64| tokio::time::sleep(Duration::from_secs(s));
    let program = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/python/cards.py");
    let mut run = Command::new(env!("CARGO_BIN_EXE_skwod-bot"));
    run.args(["run", "--dir"]).arg(dir).args(["--passphrase-env", "SKWOD_BOT_PASSPHRASE", "--", "python3"]).arg(program);
    run.env("SKWOD_BOT_PASSPHRASE", PASS).env("BOT_CHART", &chart).env("BOT_LOG", &log);
    // (`ok`: its commands are registered; until then "/deploy" is only a message.)
    let mut run = run_until(run, "ok").await;
    for (c, id) in [(alice, alice_id), (bob, bob_id)] {
        c.list_bots(server_id.to_string()).await.unwrap();
        c.sync_channel_membership(general.to_string(), server_id.to_string(), id.to_string()).await.unwrap();
    }
    // The echo starters' leftover messages are history to this run.
    alice.send_channel_message(general.to_string(), "/deploy web".into()).await.unwrap();
    let (card_id, card) = card_of(alice, general, alice_id, bot, |m| !m.rows.is_empty()).await.expect("the card arrived");
    assert_eq!(card.cards[0].title.as_deref(), Some("Deploy web?"));
    assert_eq!(card.rows[0].buttons[0].allow, [bob_id.to_string()], "`creator` became the verified id of the bot's maker");
    assert!(card.fallback);
    let row = alice.cached_message(format!("channel:{general}"), card_id.clone()).await.unwrap();
    let shown = skwod_core::trailer::decode(row.content.as_deref().unwrap()).visible;
    assert!(shown.starts_with("**Deploy web?**") && shown.contains("Service: web"), "what an older app shows: {shown}");
    assert!(card_of(bob, general, bob_id, bot, |m| m.rev == card.rev).await.is_some(), "bob sees it too");
    // The picture is an encrypted attachment a member can fetch, and is the one the card names.
    let image = card.cards[0].image.clone().unwrap();
    let blob = reqwest::Client::new().get(format!("{}/api/blobs/{}", server.base, image.blob)).bearer_auth(alice_token).send().await.unwrap();
    assert!(blob.status().is_success(), "the picture: {}", blob.status());
    let digest = skwod_crypto::sha256_hex(&blob.bytes().await.unwrap());
    let named = serde_json::json!(image.digest).as_str().and_then(|d| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, d).ok()).unwrap();
    assert_eq!(digest, hex::encode(named));

    // Alice may use the menu, and not the maker's buttons (she owns the skwod, which changes
    // nothing): her app refuses, and skwod-bot refuses an app that does not.
    let press = |c: &'static str| (server_id.to_string(), general.to_string(), card_id.clone(), c.to_string());
    let (s, ch, m, a) = press("approve");
    assert!(alice.press_bot_button(s, ch, m, a, vec![]).await.is_err(), "alice's app refuses");
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    let good = BotPress { bot: bot.into(), message: card_id.clone(), rev: card.rev.clone(), action: "approve".into(), values: vec![], at: now() };
    let raw = |p: BotPress| skwod_core::cards::encode_press(&p).unwrap();
    alice.send_channel_message(general.to_string(), raw(good.clone())).await.unwrap(); // from someone it is not for
    let theirs = alice.send_channel_message(general.to_string(), "mine".into()).await.unwrap();
    let mut bad = vec![
        BotPress { bot: alice_id.into(), ..good.clone() },
        BotPress { message: theirs, ..good.clone() },
        BotPress { rev: "0000000000000000".into(), ..good.clone() },
        BotPress { action: "nuke".into(), ..good.clone() },
        BotPress { values: vec!["x".into()], ..good.clone() },
        BotPress { at: now() - skwod_core::cards::PRESS_WINDOW_MS - 60_000, ..good.clone() },
    ];
    for p in bad.drain(..) {
        bob.send_channel_message(general.to_string(), raw(p)).await.unwrap(); // even from the maker
    }
    pause(12).await;
    assert!(presses().is_empty(), "no bad press reached the program: {:?}", presses());
    // A person's message with the same trailer has no buttons.
    let fake = alice.send_channel_message(general.to_string(), skwod_core::cards::encode_bot_message("me", &card).unwrap()).await.unwrap();
    assert!(bob.fetch_channel_messages(general.to_string(), bob_id.to_string()).await.is_ok());
    assert!(bob.press_bot_button(server_id.into(), general.into(), fake, "why".into(), vec!["risk".into()]).await.is_err());

    let (s, ch, m, a) = press("why");
    alice.press_bot_button(s, ch, m, a, vec!["risk".into()]).await.unwrap();
    assert!(wait_for(alice, general, alice_id, "alice asked: risk").await, "the menu reached the program");
    let (s, ch, m, a) = press("approve");
    bob.press_bot_button(s, ch, m, a, vec![]).await.unwrap();
    let (edited, after) = card_of(alice, general, alice_id, bot, |m| m.rows.first().is_some_and(|r| r.buttons[0].disabled)).await.expect("the card was edited in place");
    assert_eq!(edited, card_id);
    assert_eq!(after.cards[0].description.as_deref(), Some("Approved by **bobby**."));
    assert_eq!(after.cards[0].image, card.cards[0].image, "the picture was kept");
    assert_ne!(after.rev, card.rev);
    // Again, and the very same press once more: nothing.
    let (s, ch, m, a) = press("approve");
    assert!(card_of(bob, general, bob_id, bot, |m| m.rev == after.rev).await.is_some());
    assert!(bob.press_bot_button(s, ch, m, a, vec![]).await.is_err(), "turned off");
    bob.send_channel_message(general.to_string(), raw(good)).await.unwrap();
    pause(8).await;
    let seen = presses();
    assert_eq!(seen.len(), 2, "one press each: {seen:?}");
    assert!(seen[0].contains("why") && seen[0].contains(alice_id) && seen[1].contains("approve") && seen[1].contains(bob_id));
    // Presses are never conversation.
    let rows = alice.fetch_channel_messages(general.to_string(), alice_id.to_string()).await.unwrap();
    assert!(rows.iter().filter_map(|m| m.content.as_deref()).filter(|t| skwod_core::cards::is_press(t)).all(|t| !skwod_core::message_notifies(t.into())));

    // A file: the chart, as any member's attachment.
    alice.send_channel_message(general.to_string(), "/chart".into()).await.unwrap();
    let mut sent = None;
    for _ in 0..40 {
        let rows = alice.fetch_channel_messages(general.to_string(), alice_id.to_string()).await.unwrap();
        sent = rows.into_iter().filter(|m| m.author_id.as_deref() == Some(bot)).find_map(|m| m.content?.strip_prefix("\u{2}skwod/attach|").map(str::to_string));
        if sent.is_some() {
            break;
        }
        pause(1).await;
    }
    let file: serde_json::Value = serde_json::from_str(&sent.expect("the chart arrived")).unwrap();
    assert_eq!((file["kind"].as_str(), file["name"].as_str()), (Some("image"), Some("chart.png")));
    assert!(file["thumbB64"].is_string());
    let got = reqwest::Client::new().get(format!("{}/api/blobs/{}", server.base, file["blobId"].as_str().unwrap())).bearer_auth(alice_token).send().await.unwrap();
    assert!(got.status().is_success(), "the chart: {}", got.status());
    let _ = run.kill();
    let _ = run.wait();
}
