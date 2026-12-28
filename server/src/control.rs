//! Hosting lifecycle — what the admin page's **Start server / Stop / Restart** buttons drive.
//!
//! The process (and its admin page) is always up; "the server" a host starts and stops is what
//! other people can reach: the p2p endpoint, the managed LiveKit, and the API itself (which
//! answers 503 while stopped). The choice is remembered (`hosting_enabled`), so a container that
//! was started stays started across restarts and one that was stopped stays stopped.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

use axum::Router;

use crate::init::Bootstrap;
use crate::livekit::ManagedLiveKit;
use crate::p2p::P2pOptions;
use crate::state::{now_ms, AppState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Stopped,
    Starting,
    Running,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Stopped => "stopped",
            Phase::Starting => "starting",
            Phase::Running => "running",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Status {
    pub phase: Phase,
    /// Something the host should know (e.g. the p2p endpoint could not start).
    pub problem: Option<String>,
    pub p2p: bool,
    /// Announcing on the local network right now (opt-in).
    pub local_discovery: bool,
    /// The one-time owner setup code, while this process knows it (it is stored only as a hash).
    pub setup_code: Option<String>,
}

#[derive(Default)]
struct Running {
    p2p: Option<skwod_net::Host>,
    livekit: Option<ManagedLiveKit>,
}

pub struct HostControl {
    pub state: AppState,
    router: Router,
    data: PathBuf,
    /// `None` = `--no-p2p`.
    p2p: Option<P2pOptions>,
    running: tokio::sync::Mutex<Running>,
    status: Mutex<Status>,
    /// Fired by the admin page's "quit" (desktop host app) to end the process cleanly.
    pub quit: tokio::sync::Notify,
}

async fn secret(state: &AppState, name: &str) -> Option<String> {
    let v: Option<Vec<u8>> = sqlx::query_scalar("SELECT value FROM instance_secrets WHERE name = $1").bind(name).fetch_optional(&state.db).await.ok()?;
    v.and_then(|b| String::from_utf8(b).ok())
}

async fn put_secret(state: &AppState, name: &str, value: &str) {
    let _ = sqlx::query(
        "INSERT INTO instance_secrets (name, value, created_at) VALUES ($1, $2, $3)
         ON CONFLICT (name) DO UPDATE SET value = excluded.value, created_at = excluded.created_at",
    )
    .bind(name)
    .bind(value.as_bytes())
    .bind(now_ms())
    .execute(&state.db)
    .await;
}

impl HostControl {
    pub fn new(state: AppState, router: Router, data: PathBuf, p2p: Option<P2pOptions>) -> Self {
        let status = Status { phase: Phase::Stopped, problem: None, p2p: false, local_discovery: false, setup_code: None };
        Self { state, router, data, p2p, running: Default::default(), status: Mutex::new(status), quit: tokio::sync::Notify::new() }
    }

    pub fn status(&self) -> Status {
        self.status.lock().expect("status lock").clone()
    }

    fn set(&self, f: impl FnOnce(&mut Status)) {
        f(&mut self.status.lock().expect("status lock"));
    }

    pub async fn owner_claimed(&self) -> bool {
        secret(&self.state, "owner_user_id").await.is_some()
    }

    /// With `--wait-for-start`: should hosting begin without a click? Yes if the host started it
    /// before; also yes for an instance that already has an owner but predates this switch (an
    /// upgrade must not take a running skwod offline).
    pub async fn should_autostart(&self) -> bool {
        match secret(&self.state, "hosting_enabled").await.as_deref() {
            Some("1") => true,
            Some(_) => false,
            None => self.owner_claimed().await,
        }
    }

    /// The node id of this skwod (stable; derived from `<data>/p2p.key`).
    pub fn node_id(&self) -> Option<skwod_net::EndpointId> {
        self.p2p.as_ref()?;
        crate::p2p::node_id(&self.data).ok()
    }

    /// The first step of [`Self::start`]: never serve a fresh volume without an owner on the
    /// way (see `init::ensure_initialized`). Returns the owner setup code if this call made one.
    ///
    /// `SKWOD_OPEN_SIGNUP` does not change what happens here: the code is made all the same,
    /// and the setting applies once the owner has signed up (`join::signup_requires_code`).
    /// Only a debug build started with `SKWOD_DEV_NO_OWNER=1` skips it (`AppState::dev_no_owner`).
    pub(crate) async fn bootstrap(&self) -> Result<Option<String>, String> {
        if self.state.dev_no_owner {
            tracing::warn!("SKWOD_DEV_NO_OWNER is set (debug build): a fresh instance gets NO owner setup code, has no owner and takes any signup. For tests only");
            return Ok(None);
        }
        let found = crate::init::ensure_initialized(&self.state.db).await.map_err(|e| format!("bootstrap check failed: {e}"))?;
        if found == Bootstrap::LegacyOpen {
            tracing::warn!("this instance has accounts but was never initialized: SIGNUP IS OPEN and it has no owner. Run `skwod init --data <dir>` to gate it.");
        } else if self.state.open_signup {
            if self.owner_claimed().await {
                tracing::warn!("SKWOD_OPEN_SIGNUP is set and this server has its owner: anyone who can reach it can create an account without an invite");
            } else {
                tracing::warn!("SKWOD_OPEN_SIGNUP is set: it will apply once the owner has signed up with the owner setup code. Until then nobody else can create an account");
            }
        }
        Ok(match found {
            Bootstrap::AutoInitialized { join_code } => Some(join_code),
            Bootstrap::Initialized | Bootstrap::LegacyOpen => None,
        })
    }

    /// Start hosting. Idempotent. Returns the owner setup code if this call created one.
    pub async fn start(&self) -> Result<Option<String>, String> {
        let mut running = self.running.lock().await;
        if self.status().phase == Phase::Running {
            return Ok(None);
        }
        self.set(|s| {
            s.phase = Phase::Starting;
            s.problem = None;
        });

        let fresh_code = match self.bootstrap().await {
            Ok(code) => code,
            Err(e) => {
                self.set(|s| s.phase = Phase::Stopped);
                return Err(e);
            }
        };
        if let Some(code) = &fresh_code {
            self.set(|s| s.setup_code = Some(code.clone()));
        }

        // Voice: supervise a local LiveKit if its binary is available. Whether it runs is never
        // remembered here: `livekit::status` answers that when somebody asks.
        running.livekit = crate::livekit::spawn_managed(&self.state, &self.data).await;

        let mut problem = None;
        let mut lan = false;
        if let Some(opts) = &self.p2p {
            // LAN announcement: the command line can force it; otherwise it is the host's
            // remembered choice from the admin page. Default off.
            let mut opts = opts.clone();
            opts.local_discovery = opts.local_discovery || secret(&self.state, "local_discovery").await.as_deref() == Some("1");
            match self.start_p2p_with_retries(&opts).await {
                Ok(host) => {
                    lan = host.lan_advertising();
                    // Say what is actually published: the old line claimed "local network" even with
                    // LAN discovery off, and never mentioned n0 DNS, which is what new members
                    // without a DHT path depend on.
                    tracing::info!(
                        public_fallback = opts.public_fallback,
                        local_discovery = lan,
                        "p2p endpoint up (address = this instance's key; published to {})",
                        if opts.public_fallback { "Mainline DHT + n0 DNS, reachable via n0 relays" } else { "Mainline DHT only" }
                    );
                    running.p2p = Some(host);
                }
                // The TCP listener still works (VPS/reverse-proxy hosts), so this is not fatal.
                Err(e) => {
                    tracing::error!(error = %e, "p2p endpoint failed to start — serving TCP only");
                    problem = Some(format!("The peer-to-peer endpoint could not start ({e}). Friends cannot reach this server by invite until it does."));
                }
            }
        }
        self.state.serving.store(true, Ordering::SeqCst);
        put_secret(&self.state, "hosting_enabled", "1").await;
        let p2p = running.p2p.is_some();
        self.set(|s| {
            s.phase = Phase::Running;
            s.p2p = p2p;
            s.local_discovery = lan;
            s.problem = problem;
        });
        Ok(fresh_code)
    }

    /// Bring the p2p endpoint up, trying a few times: right after login (launch at login) or a
    /// wake from sleep the network is often not there for the first seconds.
    async fn start_p2p_with_retries(&self, opts: &crate::p2p::P2pOptions) -> Result<skwod_net::Host, String> {
        let mut last = String::new();
        for (attempt, pause_ms) in [0u64, 1_000, 3_000].into_iter().enumerate() {
            if pause_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(pause_ms)).await;
            }
            match crate::p2p::start(self.state.clone(), self.router.clone(), &self.data, opts).await {
                Ok(host) => return Ok(host),
                Err(e) => {
                    tracing::warn!(attempt = attempt + 1, error = %e, "p2p endpoint did not start");
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// Hosting is on, a p2p endpoint is wanted, and there is none.
    pub fn p2p_missing(&self) -> bool {
        let st = self.status();
        self.p2p.is_some() && st.phase == Phase::Running && !st.p2p
    }

    /// One more attempt at the p2p endpoint while hosting runs without it (called on a timer by
    /// `main`). `true` when it is up afterwards; the admin page's problem line is cleared.
    pub async fn retry_p2p(&self) -> bool {
        let mut running = self.running.lock().await;
        if !self.p2p_missing() || running.p2p.is_some() {
            return running.p2p.is_some();
        }
        let Some(opts) = &self.p2p else { return false };
        let mut opts = opts.clone();
        opts.local_discovery = opts.local_discovery || secret(&self.state, "local_discovery").await.as_deref() == Some("1");
        match crate::p2p::start(self.state.clone(), self.router.clone(), &self.data, &opts).await {
            Ok(host) => {
                let lan = host.lan_advertising();
                running.p2p = Some(host);
                tracing::info!("p2p endpoint up after a retry");
                self.set(|s| {
                    s.p2p = true;
                    s.local_discovery = lan;
                    s.problem = None;
                });
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "p2p endpoint still not starting");
                false
            }
        }
    }

    /// Stop hosting: close the p2p endpoint (members are disconnected), stop LiveKit, refuse the
    /// API. `remember = false` is process shutdown — the choice on disk is left as it was.
    pub async fn stop(&self, remember: bool) {
        let mut running = self.running.lock().await;
        self.state.serving.store(false, Ordering::SeqCst);
        // The copy the API reads the home relay from. An endpoint's sockets are closed with its last
        // copy: kept, this one held the UDP port, and the next start could not have it. (Starts and
        // stops take turns on `running`: it is never the endpoint of a later start.)
        *self.state.p2p_endpoint.lock().expect("p2p endpoint lock") = None;
        if let Some(host) = running.p2p.take() {
            host.shutdown().await;
        }
        *self.state.lan_key.lock().expect("lan key lock") = None;
        if let Some(livekit) = running.livekit.take() {
            livekit.stop(&self.state).await;
        }
        if remember {
            put_secret(&self.state, "hosting_enabled", "0").await;
        }
        self.set(|s| {
            s.phase = Phase::Stopped;
            s.p2p = false;
            s.local_discovery = false;
            s.problem = None;
        });
    }

    /// The invite link for `join_code` (or the bare address), while the p2p endpoint is up.
    /// Carries the LAN key only while the host is announcing on its network.
    pub fn invite(&self, join_code: Option<&str>) -> Option<String> {
        if !self.status().p2p {
            return None;
        }
        let lan_key = *self.state.lan_key.lock().expect("lan key lock");
        Some(crate::p2p::invite_link_with(self.node_id()?, join_code, lan_key))
    }

    /// The host's "let people on this network find my server faster" choice. Remembered;
    /// applied by restarting the p2p endpoint if hosting is running.
    pub async fn set_local_discovery(&self, enabled: bool) -> Result<(), String> {
        put_secret(&self.state, "local_discovery", if enabled { "1" } else { "0" }).await;
        if self.status().phase == Phase::Running {
            self.restart().await?;
        }
        Ok(())
    }

    pub async fn restart(&self) -> Result<(), String> {
        self.stop(false).await;
        self.start().await.map(|_| ())
    }

    /// A new owner setup code, replacing the old one. Only while nobody owns the instance — the
    /// bootstrap code is dead forever once ownership is claimed (join.rs).
    pub async fn rotate_setup_code(&self) -> Result<String, &'static str> {
        if self.owner_claimed().await {
            return Err("this server already has an owner");
        }
        let code = crate::init::rotate_setup_code(&self.state.db).await.map_err(|_| "could not store a new code")?;
        self.set(|s| s.setup_code = Some(code.clone()));
        Ok(code)
    }

    /// The owner and the instance's first space: what the admin page's invite link is for.
    async fn owner_space(&self) -> Result<(String, String), &'static str> {
        let owner = secret(&self.state, "owner_user_id").await.ok_or("sign up as the owner first")?;
        let space: Option<String> = sqlx::query_scalar("SELECT id FROM servers ORDER BY created_at LIMIT 1").fetch_optional(&self.state.db).await.map_err(|_| "database error")?;
        Ok((owner, space.ok_or("create a space in the app first")?))
    }

    /// The first space's standing invite link code, on the owner's behalf (made on first ask):
    /// never expires, but REQUIRES THE OWNER'S APPROVAL in the app for everyone it brings, and the
    /// pending cap holds. The admin page can therefore hand out a way to ask, never a way in.
    /// `Ok(None)`: it is turned off.
    pub async fn standing_invite(&self) -> Result<Option<String>, &'static str> {
        let (owner, space) = self.owner_space().await?;
        let live = crate::structure::standing_code(&self.state, &space, &owner).await.map_err(|_| "could not read the invite link")?;
        Ok(live.map(|(code, _)| code))
    }

    /// Reset (or turn back on) the standing link: the old code stops working, a new one is made.
    pub async fn reset_standing_invite(&self) -> Result<String, &'static str> {
        let (owner, space) = self.owner_space().await?;
        self.state.limiter.check("admin_invite", 30, crate::limiter::HOUR).map_err(|_| "too many invites — try again later")?;
        let (code, _) = crate::structure::reset_standing_code(&self.state, &space, &owner).await.map_err(|_| "could not create an invite")?;
        Ok(code)
    }

    /// Turn the standing link off: its code stops working and none is made until a reset.
    pub async fn turn_off_standing_invite(&self) -> Result<(), &'static str> {
        let (_, space) = self.owner_space().await?;
        crate::structure::turn_off_standing_code(&self.state, &space).await.map_err(|_| "could not turn the invite link off")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host on a UDP port its operator chose, with the call server left out: hosting is "on",
    /// and [`HostControl::retry_p2p`] brings the endpoint up as the timer in `main` does.
    async fn hosting() -> (HostControl, u16, tempfile::TempDir) {
        let state = crate::tests::test_state_concurrent().await;
        let data = tempfile::tempdir().unwrap();
        // A port that is free for both address families right now.
        let port = std::net::UdpSocket::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();
        let opts = P2pOptions { public_fallback: false, port: Some(port), external_addrs: Vec::new(), local_discovery: false };
        let ctl = HostControl::new(state.clone(), crate::api::router(state), data.path().to_path_buf(), Some(opts));
        (ctl, port, data)
    }

    /// On again; the endpoint is up within `main`'s and [`HostControl::start`]'s first tries.
    async fn up(ctl: &HostControl) -> bool {
        ctl.set(|s| s.phase = Phase::Running);
        for _ in 0..20 {
            if ctl.retry_p2p().await {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    fn port_now(ctl: &HostControl) -> Option<u16> {
        let endpoint = ctl.state.p2p_endpoint.lock().unwrap().clone()?;
        let port = endpoint.bound_sockets().iter().find(|s| s.is_ipv4()).map(|s| s.port());
        port
    }

    /// Stop and Start in the same process, on a fixed port, with a member connected: the port is
    /// free again. (A copy of the stopped endpoint used to be kept, and with it its sockets: no
    /// later start could have the port until the process ended.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_host_on_a_fixed_port_starts_again_after_it_was_stopped() {
        let (ctl, port, _data) = hosting().await;
        for round in 0..3 {
            assert!(up(&ctl).await, "start {round}");
            assert_eq!(port_now(&ctl), Some(port));
            let at = ctl.running.lock().await.p2p.as_ref().unwrap().loopback_addr();
            let mut cfg = skwod_net::NetConfig::member();
            (cfg.public_fallback, cfg.discovery) = (false, skwod_net::Discovery::None);
            let member = skwod_net::Member::connect(&cfg, at).await.unwrap();
            ctl.stop(false).await;
            member.close().await;
        }
        assert!(port_now(&ctl).is_none(), "nothing of the stopped endpoint is kept");
    }

    /// Stop and start take turns: a second stop at the same time finds nothing left to do, and
    /// what a stop clears is never the endpoint of a start after it.
    #[tokio::test(flavor = "multi_thread")]
    async fn stops_and_starts_at_once_leave_one_consistent_state() {
        let (ctl, port, _data) = hosting().await;
        let ctl = std::sync::Arc::new(ctl);
        for _ in 0..5 {
            assert!(up(&ctl).await);
            // (Readers meanwhile, as the invite and status requests are.)
            let reader = tokio::spawn({
                let ctl = ctl.clone();
                async move {
                    for _ in 0..200 {
                        let _ = (port_now(&ctl), ctl.invite(None));
                        tokio::task::yield_now().await;
                    }
                }
            });
            tokio::join!(ctl.stop(false), ctl.stop(false), ctl.retry_p2p());
            reader.await.unwrap();
            // Whatever the order was: stopped, and the timer does not bring it back.
            assert!(port_now(&ctl).is_none() && !ctl.status().p2p && ctl.running.lock().await.p2p.is_none());
            assert!(!ctl.retry_p2p().await);
            // A stop that waits its turn while a start is under way ends that start's endpoint;
            // a start that waits for a stop keeps its own.
            ctl.set(|s| s.phase = Phase::Running);
            tokio::join!(ctl.retry_p2p(), ctl.stop(false));
            tokio::join!(ctl.stop(false), up(&ctl));
            let running = ctl.running.lock().await.p2p.is_some();
            assert_eq!(port_now(&ctl), running.then_some(port), "the endpoint kept is the one that runs");
            ctl.stop(false).await;
        }
    }
}
