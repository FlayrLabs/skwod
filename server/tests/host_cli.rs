//! The host's command line, run as a host runs it. Docker is never called: the `docker` found
//! first on `PATH` is a script of the test's own.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SKWOD: &str = env!("CARGO_BIN_EXE_skwod");

fn said(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// The database is unpacked for the check in the data folder, not in the container's
/// 64 MB `/tmp`; without a usable data folder, in the temporary one as before.
#[test]
fn a_backup_is_checked_in_the_data_folder() {
    let (tmp, data) = setup();
    let pass = tmp.path().join("pass");
    std::fs::write(&pass, "correct horse battery staple\n").unwrap();
    assert!(Command::new(SKWOD).args(["init", "--no-livekit", "--yes", "--data"]).arg(&data).env_remove("DATABASE_URL").output().unwrap().status.success());
    let file = tmp.path().join("skwod.backup");
    let out = Command::new(SKWOD).args(["backup", "--data"]).arg(&data).arg("--passphrase-file").arg(&pass).arg("--out").arg(&file).output().unwrap();
    assert!(file.is_file(), "{}", said(&out));
    let verify = |data: &Path, tmpdir: &Path| {
        let out = Command::new(SKWOD).arg("restore").arg("--in").arg(&file).args(["--verify-only", "--data"]).arg(data).arg("--passphrase-file").arg(&pass).env("TMPDIR", tmpdir).output().unwrap();
        (out.status.success(), said(&out))
    };
    // What an interrupted check left behind goes too; a live server's files do not.
    let old = data.join(".restore-verify-00");
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join("skwod.db"), b"x").unwrap();
    assert!(Command::new("touch").args(["-t", "202001010000"]).arg(&old).status().unwrap().success());
    let no_room = tmp.path().join("no-such-folder");
    let (ok, text) = verify(&data, &no_room);
    assert!(ok && text.contains("backup is whole"), "{text}");
    let left: Vec<String> = std::fs::read_dir(&data).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.starts_with(".restore-")).collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(data.join("skwod.db").is_file());
    // No data folder on this machine: the temporary folder; and if that fails it is named.
    assert!(verify(&tmp.path().join("nowhere"), tmp.path()).0);
    let (ok, text) = verify(&tmp.path().join("nowhere"), &no_room);
    assert!(!ok && text.contains("no-such-folder"), "{text}");
}

/// `skwod init` with the default (Docker) profile and a stand-in `docker` that records, at the
/// moment the services are started, what is in the data folder. Returns (output, that record).
fn init_with_docker(dir: &Path, data: &Path, image: &str) -> (String, String) {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let docker = bin.join("docker");
    let record = dir.join("record");
    let script = format!(
        "#!/bin/sh\ncase \" $* \" in *\" up \"*) ls -a '{data}' > '{record}'; echo \"run-as=$SKWOD_RUN_AS\" >> '{record}';; esac\nexit 0\n",
        data = data.display(),
        record = record.display()
    );
    std::fs::write(&docker, script).unwrap();
    std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(SKWOD)
        .args(["init", "--yes", "--data"])
        .arg(data)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("SKWOD_IMAGE", image)
        .env_remove("DATABASE_URL")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", said(&out));
    (said(&out), std::fs::read_to_string(&record).expect("the services were started"))
}

fn setup() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    (tmp, data)
}

/// The server in the container serves nobody until Start is pressed, and pressing it
/// makes a new owner code: one printed here would never work.
#[test]
fn init_with_docker_says_what_to_do_next_and_prints_no_dead_code() {
    let (tmp, data) = setup();
    let (out, _) = init_with_docker(tmp.path(), &data, "skwod-server-test");
    assert!(!out.contains("SKWD-") && !out.contains("Join code:") && !out.contains("Invite:"), "{out}");
    assert!(!out.contains("instance is ready"), "{out}");
    for needed in ["http://127.0.0.1:3477", "One-time admin token", "Start server"] {
        assert!(out.contains(needed), "{needed:?} missing from:\n{out}");
    }
}

/// `vps-install.sh` reads the code from this output.
#[test]
fn init_without_livekit_prints_the_code_and_the_invite_as_before() {
    let (_tmp, data) = setup();
    let out = Command::new(SKWOD).args(["init", "--no-livekit", "--yes", "--data"]).arg(&data).env_remove("DATABASE_URL").output().unwrap();
    let out = said(&out);
    assert!(out.contains("Join code: SKWD-") && out.contains("Invite: ") && out.contains("Your instance is ready"), "{out}");
}

/// Whatever `init` writes is there BEFORE the services start, so the one-shot service
/// that hands the folder to the container's user hands over all of it.
#[test]
fn init_writes_nothing_after_the_services_start() {
    let (tmp, data) = setup();
    let (_, at_start) = init_with_docker(tmp.path(), &data, "skwod-server-test");
    assert!(at_start.lines().any(|l| l == "skwod.db"), "{at_start}");
    for e in std::fs::read_dir(&data).unwrap() {
        let name = e.unwrap().file_name().into_string().unwrap();
        // (SQLite's own files next to the open database are not `init`'s to leave behind.)
        assert!(at_start.lines().any(|l| l == name), "{name} was made after the services started:\n{at_start}");
    }
}

/// The settings in `<data>/.env`, unquoted.
fn compose_env(data: &Path) -> std::collections::BTreeMap<String, String> {
    let text = std::fs::read_to_string(data.join(".env")).unwrap_or_default();
    let of = |l: &str| l.split_once('=').map(|(k, v)| (k.to_string(), v.trim_matches('\'').to_string()));
    text.lines().filter(|l| !l.starts_with('#')).filter_map(of).collect()
}

/// `docker compose` run again by hand uses the same folder, user and image. The folder is the
/// one the file is in, whatever it is called and wherever it goes.
#[test]
fn init_saves_what_compose_needs() {
    let (tmp, data) = setup();
    let (_, at_start) = init_with_docker(tmp.path(), &data, "skwod-server-test");
    let run_as = at_start.lines().find_map(|l| l.strip_prefix("run-as=")).unwrap();
    let env = compose_env(&data);
    for (name, value) in [("SKWOD_DATA", "./"), ("SKWOD_RUN_AS", run_as), ("SKWOD_IMAGE", "skwod-server-test")] {
        assert_eq!(env.get(name).map(String::as_str), Some(value), "{name} in {env:?}");
    }
    assert_eq!(std::fs::metadata(data.join(".env")).unwrap().permissions().mode() & 0o777, 0o600);
}

/// `init` run again with another image: what it starts is what a later `docker compose up`
/// starts too. The host's own lines stay.
#[test]
fn init_with_a_new_image_saves_that_one() {
    let (tmp, data) = setup();
    init_with_docker(tmp.path(), &data, "skwod-server-old");
    let env = data.join(".env");
    let own = format!("{}# mine\nSKWOD_API_PORT=3999\n", std::fs::read_to_string(&env).unwrap());
    std::fs::write(&env, own).unwrap();
    init_with_docker(tmp.path(), &data, "skwod-server-new");
    let text = std::fs::read_to_string(&env).unwrap();
    assert!(text.contains("SKWOD_IMAGE='skwod-server-new'") && !text.contains("skwod-server-old"), "{text}");
    assert!(text.contains("# mine\nSKWOD_API_PORT=3999\n"), "{text}");
    assert_eq!(text.matches("SKWOD_IMAGE=").count(), 1, "{text}");
}

/// A server that was moved or restored is the one `docker compose up` in its folder starts:
/// never a new, empty one in the folder it used to be in, or in a volume.
#[test]
fn a_moved_or_restored_server_is_the_one_compose_starts() {
    let (tmp, data) = setup();
    init_with_docker(tmp.path(), &data, "skwod-server-test");
    let run = |args: &[&dyn AsRef<std::ffi::OsStr>]| {
        let out = Command::new(SKWOD).args(args.iter().map(|a| a.as_ref())).env("SKWOD_BACKUP_PASSPHRASE", "correct horse battery staple").env_remove("DATABASE_URL").output().unwrap();
        assert!(out.status.success(), "{}", said(&out));
        said(&out)
    };
    let moved = tmp.path().join("moved");
    run(&[&"move-data", &"--from", &data, &"--to", &moved]);
    let env = compose_env(&moved);
    assert_eq!(env.get("SKWOD_DATA").map(String::as_str), Some("./"), "{env:?}");

    let file = tmp.path().join("skwod.backup");
    run(&[&"backup", &"--data", &moved, &"--out", &file]);
    // In the place of a server: with that one's image, which the backup does not name.
    let out = run(&[&"restore", &"--in", &file, &"--data", &moved, &"--replace"]);
    let env = compose_env(&moved);
    assert_eq!(env.get("SKWOD_DATA").map(String::as_str), Some("./"), "{env:?}");
    assert_eq!(env.get("SKWOD_IMAGE").map(String::as_str), Some("skwod-server-test"), "{env:?}");
    assert!(out.contains("skwod-server-test"), "says which version compose will start:\n{out}");
    // In a new folder: no image is known (compose asks for one), but the folder is right.
    let new = tmp.path().join("new");
    run(&[&"restore", &"--in", &file, &"--data", &new]);
    assert!(new.join("docker-compose.yml").is_file());
    let env = compose_env(&new);
    assert_eq!((env.get("SKWOD_DATA").map(String::as_str), env.get("SKWOD_IMAGE")), (Some("./"), None), "{env:?}");
}
