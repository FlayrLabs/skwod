# Skwod

End-to-end encrypted group chat for small groups of people who know each other, where the
server is a machine one of you owns. Channels, direct messages, attachments, a feed with stories,
and voice and video calls — on iOS, macOS and Android, over one shared Rust core.

This repository is Skwod's open-source encryption core and server: everything needed to check
how messages are encrypted and to run your own server. The apps are not in it (see
[Getting the apps](#getting-the-apps)). (A checkout that does have `apps/` is the team's
full-source tree; the apps' build notes are in `apps/README.md` there.)

Two words in the apps: a **server** is the hosted instance you sign in to, and a **skwod** is a
group on a server with its own channels, roles and members. One server can host several skwods.

No central Skwod server holds your chats. Someone in the group presses **Start server** on a Mac, a home
server or a VPS and sends the others an invite link. The server stores ciphertext, public keys and
routing metadata; it cannot read a message, and neither can whoever runs it.

> **Read this before relying on it.** The message protocol is Signal's own
> [`libsignal`](https://github.com/signalapp/libsignal). What Skwod builds *around* it — the key
> directory, the sealed mailbox, device linking, key backup, call keys, the p2p transport — is
> **our integration, and it has not been independently audited**. Nobody outside the project has
> reviewed it. [`docs/SECURITY.md`](docs/SECURITY.md) describes the model and ends with "Remaining
> gaps versus Signal"; that list is part of the model. If your safety depends on a messenger, use
> Signal.

## What is in the box

| | |
|---|---|
| Shared core | Rust (`core/`): protocol, sync engine, encrypted on-device cache, p2p transport; the surface every app calls (`core/skwod-core`, bound into Swift and Kotlin with [UniFFI](https://mozilla.github.io/uniffi-rs/)) |
| Protocol | `libsignal` v0.110.0: PQXDH (X25519 + Kyber-1024), Double Ratchet + SPQR, Sender Keys, Sealed Sender, safety numbers. No in-house protocol code. |
| Server | One Rust binary (`server/`). SQLite and an encrypted blob directory by default, Postgres optional. |
| Reaching a server | By the server's key over [iroh](https://github.com/n0-computer/iroh) (QUIC, hole punching, relay fallback) — no domain, no port forwarding. An `https://` address on a VPS also works. See [`docs/P2P.md`](docs/P2P.md). |
| Calls | A self-hosted [LiveKit](https://github.com/livekit/livekit) SFU bundled with the server; media frames are encrypted end to end with keys the clients distribute over libsignal sessions. |
| Push | An optional blind gateway (`push-gateway/`, a Cloudflare Worker) that is told only "wake this device". See [`docs/PUSH.md`](docs/PUSH.md). |
| Host tools | The tray app that runs a server on Windows and Linux (`host/`), the Docker image, the VPS installer and the Unraid template (`deploy/`) |
| Apps | iPhone, iPad and Mac (SwiftUI) and Android (Kotlin, Jetpack Compose). Not in this repository: they are distributed as builds only. |

## Getting the apps

- **iPhone and iPad:** on the App Store (coming soon). See [skwod.io](https://skwod.io).
- **Android:** on Google Play (coming soon). See [skwod.io](https://skwod.io).
- **Mac:** the download button on [skwod.io](https://skwod.io), or the newest release at
  [FlayrLabs/skwod-releases](https://github.com/FlayrLabs/skwod-releases/releases/latest). The Mac
  app updates itself from there.

The apps' source code is not published. The encryption, sync and transport code every app runs
is the Rust core in `core/`, and the server they talk to is `server/`; both are here in full. The
apps' own code (their screens, how each stores keys on the device, notifications, link previews)
is not, so it cannot be checked from this repository. [`RELEASE-SIGNING.md`](RELEASE-SIGNING.md)
and "Checking a first install" in [`docs/SECURITY.md`](docs/SECURITY.md) say how to check that a
download is an official build.

## Security model

[`docs/SECURITY.md`](docs/SECURITY.md) is the authoritative description: the threat model, what
libsignal provides, what is ours, what metadata the server sees, how devices are linked, how
updates are signed, and the gaps. In short:

- The server is treated as untrusted, even though a member owns it. Content and private keys never
  reach it in plaintext.
- No session without a post-quantum KEM. Calls fail closed.
- The server **does** see the social graph: who is a member, who posts in which channel and when,
  presence. Signal hides most of that; Skwod does not.
- Not audited as integrated. No reproducible builds.

Found a vulnerability? Please report it privately — see [`SECURITY.md`](SECURITY.md).

## Hosting a server

[`docs/SELF-HOSTING.md`](docs/SELF-HOSTING.md) covers each way and says plainly which were
verified and which were not:

- **A Mac** — the Mac app has a **Start server** button; server and LiveKit are bundled.
- **Unraid** — add the template and press Apply: [`docs/UNRAID.md`](docs/UNRAID.md) is a
  step-by-step guide for people who have never used Docker.
- **Docker, Synology** — one container: the published image `ghcr.io/flayrlabs/skwod-server`
  (amd64 and arm64, signed) pinned by digest, or `docker build -t skwod-server .` at the
  repository root, then [`deploy/docker-compose.yml`](deploy/docker-compose.yml).
- **A VPS with your own domain** — `sudo ./deploy/vps-install.sh chat.example.com you@example.com`.
- **A Windows or Linux PC** — the tray app in `host/`. Its packages have not been built or run on
  those systems yet.

Running a server makes you its operator. Read "Content policy & operator responsibilities" in that
guide before inviting people you do not know.

## Building

The core, the server, the host tools and the push gateway build from this repository; nothing is
downloaded from the project's own servers.

Common prerequisites: [rustup](https://rustup.rs) (the toolchain, Rust 1.93.1, is pinned by the
`rust-toolchain.toml` files and installed on first use) and `protoc` (`brew install protobuf` /
`apt install protobuf-compiler`) — libsignal compiles its protobuf definitions at build time.

### Server and core

```sh
cd server && cargo build --release      # → target/release/skwod
cargo test

cd ../core && cargo build && cargo test
```

`skwod run --data ./skwod-data` starts a server; `skwod --help` lists the rest.

### Push gateway (optional)

`push-gateway/` is a Cloudflare Worker; see its [README](push-gateway/README.md). Without a gateway
the iPhone app notifies only while it is running.

## Repository layout

```
core/            Rust core, shared by every app
  skwod-crypto/    libsignal integration: stores, certificates, attachments, backup, device links
  skwod-net/       p2p transport (iroh): host, member, invites, loopback proxy, voice tunnel
  skwod-sync/      sync engine, API client, encrypted local cache
  skwod-core/      the UniFFI surface the apps call
server/          the self-hostable server (binary: skwod)
host/            tray app that runs the server on Windows and Linux
push-gateway/    blind push gateway (Cloudflare Worker)
deploy/          Docker Compose files, VPS installer, Unraid template, image smoke test
docs/            security model, architecture, decisions, p2p, push, self-hosting
```

## What is not in this repository

- **The apps.** The iPhone, iPad, Mac and Android apps are distributed as builds only (see
  [Getting the apps](#getting-the-apps)); their source is not published here.
- **The skwod.io site.** Its source is not published here. The one file under `web/` is the icon
  the Unraid template shows.
- **Signing keys and store credentials.** Official builds are signed by Flayr Labs LLC; the keys
  are not here and cannot be. [`RELEASE-SIGNING.md`](RELEASE-SIGNING.md) describes how releases
  are signed and published so you can check an official build.

## Contributing

Issues and pull requests are welcome for what is in this repository: the core, the server, the
host tools, the push gateway and the docs. Bug reports about the apps and the site are welcome as
issues too; this repository does not take changes to them, as their source is not here.
[`CONTRIBUTING.md`](CONTRIBUTING.md) has the build and test commands for every part, the pull
request rules and the sign-off; [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) applies. A few things
to know first:

- **Security bugs go to [`SECURITY.md`](SECURITY.md), not the issue tracker.**
- Changes under `core/skwod-crypto`, to key handling or to anything in the "Non-negotiable
  invariants" of `docs/SECURITY.md` need a clear rationale and tests, and will be reviewed slowly
  on purpose. Do not add protocol code; Skwod uses libsignal as shipped.
- Run the tests for what you touch (`cargo test` in `core/` and `server/`, `cargo clippy`,
  `npm test` in `push-gateway/`). State in the pull request what you ran and what you could not
  run.
- Say what was verified and what was not. The docs here do, and that is deliberate.
- By contributing you agree that your contribution is licensed under AGPL-3.0-only, the licence
  of this repository.

## Licence

Copyright © the Skwod contributors.

The code in this repository is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License, **version 3 only**, as published by the Free
Software Foundation. It is distributed WITHOUT ANY WARRANTY. See [`LICENSE`](LICENSE). The licence
is AGPL because the core and the server link `libsignal`, which is AGPL-3.0-only.

If you run a modified Skwod server for other people, the AGPL (§13) requires you to offer them the
source of your modified version.

Third-party components and their licences: [`NOTICE`](NOTICE) and
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

## Name and logo

The code here is free; the name is not. "Skwod", the Skwod logo and the app icons are trademarks of
Flayr Labs LLC and are **not** licensed under the AGPL. You may fork, modify and redistribute the
code, but a modified version that you distribute must use a different name and different icons.
The full policy, including what you may do without asking, is in [`TRADEMARKS.md`](TRADEMARKS.md).

Skwod is not affiliated with, endorsed by, or sponsored by Signal Messenger, LLC.
