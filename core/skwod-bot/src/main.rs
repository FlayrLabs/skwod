//! `skwod-bot`: runs a Skwod bot on its maker's machine (docs/BOTS.md).
//!
//! ```text
//! skwod-bot init --server https://chat.example --dir ./mybot --passphrase-env SKWOD_BOT_PASSPHRASE
//!     (asks for the setup code shown in the app; never take it on the command line)
//! skwod-bot run  --dir ./mybot --passphrase-env SKWOD_BOT_PASSPHRASE -- python3 bot.py
//! ```
//!
//! `skwod-bot` is a headless Skwod member built on the same core the apps use: it holds the bot's
//! libsignal keys, and every message stays end-to-end encrypted. The bot's own program is a child
//! process that talks to it over standard input and output, one JSON object per line
//! (`protocol.rs`). No port is opened, so nothing else on the machine can drive the bot, and the
//! program never sees a key.

#![forbid(unsafe_code)]

mod keys;
mod link;
mod protocol;
mod rich;
mod attach;
mod runner;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use skwod_core::SkwodClient;
use zeroize::Zeroizing;

use keys::KeySource;
use link::Link;

const CONFIG_FILE: &str = "bot.json";
const SESSION_FILE: &str = "session.sealed";
const STORE_FILE: &str = "store.sqlite3";
const SESSION_AAD: &[u8] = b"skwod-bot-session-v1";
/// How long `init` waits for the creator to approve.
const APPROVAL_WAIT: Duration = Duration::from_secs(15 * 60);

/// What `skwod-bot` keeps in the clear: nothing secret.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    /// A web address, or `skwod://join/<key>` (`link::canonical`).
    pub server: String,
    pub bot_id: String,
    pub server_id: String,
    pub creator_id: String,
    pub username: String,
    pub pinned_server_key: String,
}

/// The session token, sealed under the store key.
#[derive(Serialize, Deserialize)]
struct Session {
    token: String,
    rotated_at: i64,
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).map_err(|e| e.to_string())
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn save_session(dir: &Path, key: &[u8; 32], s: &Session) -> Result<(), String> {
    let plain = Zeroizing::new(serde_json::to_vec(s).map_err(|e| e.to_string())?);
    write_private(&dir.join(SESSION_FILE), &skwod_crypto::aead::seal(key, SESSION_AAD, &plain))
}

fn load_session(dir: &Path, key: &[u8; 32]) -> Result<Session, String> {
    let sealed = std::fs::read(dir.join(SESSION_FILE)).map_err(|_| "no session here (run `skwod-bot init` first)".to_string())?;
    let plain = Zeroizing::new(skwod_crypto::aead::open(key, SESSION_AAD, &sealed).ok_or("wrong passphrase or key (the session does not open)")?);
    serde_json::from_slice(&plain).map_err(|_| "the session file is damaged".into())
}

struct Args {
    command: String,
    server: Option<String>,
    dir: PathBuf,
    keys: Option<KeySource>,
    code_env: Option<String>,
    program: Vec<String>,
    /// `run --attachment-keys`: pass raw bodies (file keys included) to the program.
    attachment_keys: bool,
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  skwod-bot init --server ADDRESS --dir DIR (--passphrase-env NAME | --passphrase-file PATH | --keychain) [--code-env NAME]\n  skwod-bot run --dir DIR (--passphrase-env NAME | --passphrase-file PATH | --keychain) [--attachment-keys] -- PROGRAM [ARGS...]\n\nADDRESS is an https:// address, or the Skwod key or invite link of a server without one.\nThe setup code is read from the terminal (or from the variable --code-env names), never from the command line.\n--attachment-keys: hand the program raw message bodies, file keys included (off: files arrive as metadata; ask for one with a `download` request)."
    );
    std::process::exit(2)
}

fn parse_args() -> Args {
    let mut it = std::env::args().skip(1);
    let command = it.next().unwrap_or_else(|| usage());
    let mut a = Args { command, server: None, dir: PathBuf::from("."), keys: None, code_env: None, program: Vec::new(), attachment_keys: false };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--server" => a.server = Some(it.next().unwrap_or_else(|| usage())),
            "--dir" => a.dir = PathBuf::from(it.next().unwrap_or_else(|| usage())),
            "--passphrase-env" => a.keys = Some(KeySource::PassphraseEnv(it.next().unwrap_or_else(|| usage()))),
            "--passphrase-file" => a.keys = Some(KeySource::PassphraseFile(PathBuf::from(it.next().unwrap_or_else(|| usage())))),
            "--keychain" => a.keys = Some(KeySource::Keychain),
            "--code-env" => a.code_env = Some(it.next().unwrap_or_else(|| usage())),
            "--attachment-keys" => a.attachment_keys = true,
            "--" => {
                a.program = it.by_ref().collect();
                break;
            }
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage()
            }
        }
    }
    a
}

#[tokio::main]
async fn main() {
    let args = parse_args();
    let result = match args.command.as_str() {
        "init" => init(&args).await,
        "run" => run(&args).await,
        _ => usage(),
    };
    if let Err(e) = result {
        eprintln!("skwod-bot: {e}");
        std::process::exit(1);
    }
}

fn read_code(args: &Args) -> Result<Zeroizing<String>, String> {
    if let Some(name) = &args.code_env {
        return std::env::var(name).map(Zeroizing::new).map_err(|_| format!("{name} is not set"));
    }
    eprint!("Setup code from the app: ");
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(line.trim().to_string()))
}

async fn open_client(cfg: &Config, link: &Link, token: &str, dir: &Path, key: &[u8; 32]) -> Result<Arc<SkwodClient>, String> {
    let client = SkwodClient::new(link.base.clone(), link.credential(token).await?);
    client.attach_cache(dir.join(STORE_FILE).to_string_lossy().into_owned(), hex::encode(key)).await.map_err(|e| format!("cannot open the bot's store: {e}"))?;
    client.set_pinned_server_key(cfg.pinned_server_key.clone()).await.map_err(|e| format!("server key: {e}"))?;
    Ok(client)
}

/// `skwod-bot init`: register the bot with its setup code, make its device, prove the key, and
/// wait for its maker's app to approve it.
async fn init(args: &Args) -> Result<(), String> {
    let server = link::canonical(args.server.as_deref().ok_or("--server is required")?)?;
    let keys = args.keys.clone().ok_or("choose where the store key comes from: --passphrase-env, --passphrase-file or --keychain")?;
    std::fs::create_dir_all(&args.dir).map_err(|e| e.to_string())?;
    if args.dir.join(CONFIG_FILE).exists() {
        return Err("this directory already holds a bot".into());
    }
    let code = read_code(args)?;
    let link = Link::open(&server).await?;
    let identity = skwod_core::fetch_server_identity(link.base.clone()).await.map_err(|e| format!("cannot reach the server: {e}"))?;
    let session = skwod_core::bot_register(&link.base, &code).await.map_err(|e| format!("the setup code was not accepted (it is single use and lasts 10 minutes): {e}"))?;
    let cfg = Config {
        server,
        bot_id: session.user_id.clone(),
        server_id: session.server_id.clone(),
        creator_id: session.creator_id.clone(),
        username: session.username.clone(),
        pinned_server_key: identity.server_public,
    };
    let key = keys.store_key(&args.dir, &cfg.bot_id, true)?;
    save_session(&args.dir, &key, &Session { token: session.token.clone(), rotated_at: now_ms() })?;
    write_private(&args.dir.join(CONFIG_FILE), &serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?)?;
    let client = open_client(&cfg, &link, &session.token, &args.dir, &key).await?;
    client.register_device().await.map_err(|e| format!("cannot register the bot's device: {e}"))?;
    client.bot_send_key_proof(&cfg.server_id, &cfg.bot_id, &code).await.map_err(|e| format!("key proof: {e}"))?;
    // Of the key made here, computed here: comparing it with the app's catches a swapped key.
    let fp = client.bot_own_fingerprint().await;
    println!("Bot {} is registered.", cfg.username);
    println!("Its key fingerprint is: {fp}");
    println!("Check that the app shows the same, then finish adding it there.");
    println!("Waiting for the app to approve it…");
    let deadline = tokio::time::Instant::now() + APPROVAL_WAIT;
    while tokio::time::Instant::now() < deadline {
        match client.bot_accept_creator(&code).await {
            Ok(true) => {
                println!("Approved. Start it with: skwod-bot run --dir {} … -- <your program>", args.dir.display());
                return Ok(());
            }
            // A connection that comes and goes while somebody is looking for the button is no
            // refusal: the setup code is spent, so giving up here means starting all over.
            Ok(false) => {}
            Err(e) if e.to_string().contains(runner::UNREACHED) || e.to_string().contains("http status 5") => {}
            Err(e) => return Err(format!("the approval was refused: {e}")),
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    Err("not approved in time; run `skwod-bot init` again with a fresh code (remove the bot in the app first)".into())
}

/// `skwod-bot run -- PROGRAM…`: run the bot and its program.
async fn run(args: &Args) -> Result<(), String> {
    if args.program.is_empty() {
        return Err("name the bot's program after `--`".into());
    }
    let keys = args.keys.clone().ok_or("choose where the store key comes from: --passphrase-env, --passphrase-file or --keychain")?;
    let cfg: Config = serde_json::from_slice(&std::fs::read(args.dir.join(CONFIG_FILE)).map_err(|_| "no bot here (run `skwod-bot init` first)")?).map_err(|_| "bot.json is damaged")?;
    let key = keys.store_key(&args.dir, &cfg.bot_id, false)?;
    let mut session = load_session(&args.dir, &key)?;
    let link = Link::open_patiently(&cfg.server).await?;
    // Keep the token fresh (weekly), the way the apps do.
    if now_ms() - session.rotated_at > 6 * 24 * 3600 * 1000 {
        let rk = skwod_core::new_rotation_key();
        if let Ok(s) = skwod_core::rotate_session(link.base.clone(), link.credential(&session.token).await?, rk).await {
            session = Session { token: s.token, rotated_at: now_ms() };
            save_session(&args.dir, &key, &session)?;
        }
    }
    let client = open_client(&cfg, &link, &session.token, &args.dir, &key).await?;
    if client.bind_session().await.is_err() {
        // The session ran out (30 idle days, or a year): sign back in with the device's key.
        let token = client.bot_relogin(&link.base).await.map_err(|e| format!("cannot sign in again (is the bot still approved, and are bots on?): {e}"))?;
        session = Session { token: token.clone(), rotated_at: now_ms() };
        save_session(&args.dir, &key, &session)?;
        client.go_online(link.base.clone(), link.credential(&token).await?, Some(cfg.pinned_server_key.clone())).await.map_err(|e| format!("cannot sign in: {e}"))?;
    }
    if client.bot_self().await.is_none() {
        return Err("this bot was never approved; run `skwod-bot init` again".into());
    }
    tokio::select! {
        r = runner::run(client, cfg, args.program.clone(), keys, &args.dir, args.attachment_keys) => r,
        why = link.watch() => Err(why),
    }
}
