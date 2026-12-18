//! The bot's keys at rest. Everything `skwod-bot` keeps (the libsignal store, the session
//! token) is in its own directory, encrypted under one 32-byte store key that never touches the
//! disk in the clear. The key comes from:
//!
//! - a **passphrase** (`--passphrase-env NAME`, or `--passphrase-file PATH`): Argon2id over the
//!   passphrase and a random salt kept beside the store. For headless machines.
//! - the **OS keychain** (`--keychain`, opt-in): macOS Keychain (`security`), Linux Secret Service
//!   (`secret-tool`). A random key is made at `init` and stored there under the bot's id.
//!
//! The bot's own program never receives a key.

use std::path::{Path, PathBuf};
use std::process::Command;

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// Where the store key comes from.
#[derive(Clone, Debug)]
pub enum KeySource {
    PassphraseEnv(String),
    PassphraseFile(PathBuf),
    Keychain,
}

const SALT_FILE: &str = "store.salt";
const KEYCHAIN_SERVICE: &str = "io.skwod.bot";

impl KeySource {
    /// The store key for the bot in `dir` (`account`: the bot's id, for the keychain). `create`:
    /// at `init`, make the salt or keychain entry if there is none.
    pub fn store_key(&self, dir: &Path, account: &str, create: bool) -> Result<Zeroizing<[u8; 32]>, String> {
        match self {
            KeySource::PassphraseEnv(name) => {
                let pass = Zeroizing::new(std::env::var(name).map_err(|_| format!("{name} is not set"))?);
                derive(&pass, &salt(dir, create)?)
            }
            KeySource::PassphraseFile(path) => {
                let pass = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("cannot read the passphrase file: {e}"))?);
                derive(pass.trim_end_matches(['\r', '\n']), &salt(dir, create)?)
            }
            KeySource::Keychain => keychain_key(account, create),
        }
    }
}

fn derive(pass: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    if pass.chars().count() < 12 {
        return Err("the passphrase must be at least 12 characters".into());
    }
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(pass.as_bytes(), salt, out.as_mut()).map_err(|e| e.to_string())?;
    Ok(out)
}

fn salt(dir: &Path, create: bool) -> Result<Vec<u8>, String> {
    let path = dir.join(SALT_FILE);
    match std::fs::read(&path) {
        Ok(s) if s.len() == 16 => Ok(s),
        Ok(_) => Err("the store's salt file is damaged".into()),
        Err(_) if create => {
            let s: [u8; 16] = skwod_crypto::random_bytes();
            crate::write_private(&path, &s)?;
            Ok(s.to_vec())
        }
        Err(_) => Err("no store here (run `skwod-bot init` first)".into()),
    }
}

fn keychain_key(account: &str, create: bool) -> Result<Zeroizing<[u8; 32]>, String> {
    if let Some(hexkey) = keychain_get(account)? {
        let bytes = Zeroizing::new(hex::decode(hexkey.trim()).map_err(|_| "the keychain entry is damaged".to_string())?);
        let mut out = Zeroizing::new([0u8; 32]);
        if bytes.len() != 32 {
            return Err("the keychain entry is damaged".into());
        }
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    if !create {
        return Err("no keychain entry for this bot".into());
    }
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(skwod_crypto::random_bytes());
    keychain_set(account, &hex::encode(key.as_ref()))?;
    Ok(key)
}

fn keychain_get(account: &str) -> Result<Option<Zeroizing<String>>, String> {
    let out = if cfg!(target_os = "macos") {
        Command::new("security").args(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w"]).output()
    } else if cfg!(target_os = "linux") {
        Command::new("secret-tool").args(["lookup", "service", KEYCHAIN_SERVICE, "account", account]).output()
    } else {
        return Err("--keychain is supported on macOS and Linux; use a passphrase here".into());
    }
    .map_err(|e| format!("cannot reach the keychain: {e}"))?;
    if !out.status.success() || out.stdout.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned())))
}

fn keychain_set(account: &str, value: &str) -> Result<(), String> {
    let status = if cfg!(target_os = "macos") {
        // `-w` on the command line is visible to other processes for a moment; `security` reads
        // the password from its prompt when `-w` is last and given no value.
        let mut child = Command::new("security")
            .args(["add-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-U", "-w"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot reach the keychain: {e}"))?;
        use std::io::Write;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(stdin, "{value}");
            let _ = writeln!(stdin, "{value}");
        }
        child.wait()
    } else if cfg!(target_os = "linux") {
        let mut child = Command::new("secret-tool")
            .args(["store", "--label", "Skwod bot store key", "service", KEYCHAIN_SERVICE, "account", account])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot reach the keychain: {e}"))?;
        use std::io::Write;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = write!(stdin, "{value}");
        }
        child.wait()
    } else {
        return Err("--keychain is supported on macOS and Linux; use a passphrase here".into());
    }
    .map_err(|e| format!("keychain: {e}"))?;
    if status.success() {
        // Read back: a store sealed under a key the keychain did not keep could never be opened.
        match keychain_get(account)? {
            Some(kept) if kept.trim() == value => Ok(()),
            _ => Err("the keychain did not keep the key; use a passphrase instead".into()),
        }
    } else {
        Err("the keychain refused to store the key".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passphrase_gives_the_same_key_with_the_same_salt_only() {
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("SKWOD_BOT_TEST_PASS_A", "correct horse battery staple");
        let src = KeySource::PassphraseEnv("SKWOD_BOT_TEST_PASS_A".into());
        assert!(src.store_key(dir.path(), "b1", false).is_err(), "no store before init");
        let k1 = src.store_key(dir.path(), "b1", true).unwrap();
        let k2 = src.store_key(dir.path(), "b1", false).unwrap();
        assert_eq!(*k1, *k2);
        let other = tempfile::tempdir().unwrap();
        assert_ne!(*k1, *src.store_key(other.path(), "b1", true).unwrap(), "another salt");
        std::env::set_var("SKWOD_BOT_TEST_PASS_B", "short");
        assert!(KeySource::PassphraseEnv("SKWOD_BOT_TEST_PASS_B".into()).store_key(dir.path(), "b1", false).is_err());
    }
}
