//! Roles and permissions end to end, the way the apps use them (0.56.3): a role made with no
//! position (every app sends none), given to a member, lets that member do what its bit says;
//! without the role, and again after it is taken away, the host refuses. Every permission bit
//! the apps offer is covered by one table. Each role change is announced on the server's topic
//! (`roles_changed`, and `channels_changed` when channel access may have moved), so members'
//! apps act on it at once.

use axum::http::StatusCode;
use axum::Router;
use base64::Engine;
use serde_json::{json, Value};

use crate::accounts_tests::b64;
use crate::audit_tests::{hosted, member};
use crate::perms::*;
use crate::state::AppState;
use crate::tests::{send, test_state};

/// Something a member may or may not do, judged by the host's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    CreateChannel,
    RenameChannel,
    DeleteChannel,
    CreateRole,
    AssignRole,
    RenameServer,
    Kick,
    Ban,
    DeleteOthersMessage,
    PinMessage,
    CreateInvite,
    Send,
    Read,
    Attach,
    React,
    ConnectVoice,
    /// Connect is granted to everyone in these cases; Speak decides whether the call token may
    /// publish (LiveKit's `canPublish`).
    Speak,
}

/// Every bit the apps' role editors offer (and the two the default role carries that they now
/// offer too), with what it lets a member do. Mention Everyone is honored by the apps alone
/// (an @everyone is end-to-end encrypted): no host action to test here.
fn table() -> Vec<(&'static str, i64, Vec<Action>)> {
    use Action::*;
    vec![
        ("Manage Channels", MANAGE_CHANNELS, vec![CreateChannel, RenameChannel, DeleteChannel]),
        ("Manage Roles", MANAGE_ROLES, vec![CreateRole, AssignRole]),
        ("Manage Server", MANAGE_SERVER, vec![RenameServer]),
        ("Kick Members", KICK_MEMBERS, vec![Kick]),
        ("Ban Members", BAN_MEMBERS, vec![Ban]),
        ("Manage Messages", MANAGE_MESSAGES, vec![DeleteOthersMessage, PinMessage]),
        ("Manage Invites", MANAGE_INVITES, vec![CreateInvite]),
        ("Send Messages", SEND_MESSAGES, vec![Send]),
        ("Read Messages", READ_MESSAGES, vec![Read]),
        ("Attach Files", ATTACH_FILES, vec![Attach]),
        ("Add Reactions", ADD_REACTIONS, vec![React]),
        ("Connect", CONNECT_VOICE, vec![ConnectVoice]),
        ("Speak", SPEAK_VOICE, vec![Speak]),
        (
            "Administrator",
            ADMINISTRATOR,
            vec![CreateChannel, RenameChannel, DeleteChannel, CreateRole, AssignRole, RenameServer, Kick, Ban, DeleteOthersMessage, PinMessage, CreateInvite],
        ),
    ]
}

struct World {
    state: AppState,
    app: Router,
    owner: String,
    server: String,
    channel: String,
    voice: String,
    tester_id: String,
    tester: String,
    /// A role with no rank and no permissions, for Assign Role to hand out.
    flat_role: String,
    everyone: String,
    n: std::cell::Cell<u32>,
}

impl World {
    async fn new() -> Self {
        let state = test_state().await;
        let (app, _owner_id, owner, server, channel) = hosted(&state).await;
        seed_livekit(&state).await;
        let (tester_id, tester) = member(&app, &owner, &server, "tester").await;
        let voice = channel_of(&app, &owner, &server, "voice").await;
        let flat_role = role(&app, &owner, &server, 0, Some(0)).await.0;
        let everyone = everyone_role(&app, &owner, &server).await;
        Self { state, app, owner, server, channel, voice, tester_id, tester, flat_role, everyone, n: std::cell::Cell::new(0) }
    }

    fn fresh(&self, what: &str) -> String {
        self.n.set(self.n.get() + 1);
        format!("{what}{}", self.n.get())
    }

    async fn target(&self) -> String {
        member(&self.app, &self.owner, &self.server, &self.fresh("target")).await.0
    }

    /// What the host answers when the tester tries `action`.
    async fn attempt(&self, action: Action) -> StatusCode {
        let (app, t, s, c) = (&self.app, self.tester.as_str(), self.server.as_str(), self.channel.as_str());
        match action {
            Action::CreateChannel => send(app, "POST", &format!("/api/servers/{s}/channels"), Some(t), Some(json!({ "name_ciphertext": b64(b"new") }))).await.0,
            Action::RenameChannel => send(app, "PATCH", &format!("/api/channels/{c}"), Some(t), Some(json!({ "name_ciphertext": b64(b"renamed") }))).await.0,
            Action::DeleteChannel => {
                let doomed = channel_of(app, &self.owner, s, "text").await;
                send(app, "DELETE", &format!("/api/channels/{doomed}"), Some(t), None).await.0
            }
            Action::CreateRole => send(app, "POST", &format!("/api/servers/{s}/roles"), Some(t), Some(json!({ "name_ciphertext": b64(b"made") }))).await.0,
            Action::AssignRole => {
                let who = self.target().await;
                send(app, "PUT", &format!("/api/servers/{s}/members/{who}/roles/{}", self.flat_role), Some(t), None).await.0
            }
            Action::RenameServer => send(app, "PATCH", &format!("/api/servers/{s}"), Some(t), Some(json!({ "name_ciphertext": b64(b"server") }))).await.0,
            Action::Kick => {
                let who = self.target().await;
                send(app, "DELETE", &format!("/api/servers/{s}/members/{who}"), Some(t), None).await.0
            }
            Action::Ban => {
                let who = self.target().await;
                send(app, "POST", &format!("/api/servers/{s}/bans/{who}"), Some(t), Some(json!({}))).await.0
            }
            Action::DeleteOthersMessage => {
                let m = post(app, &self.owner, c).await;
                send(app, "DELETE", &format!("/api/messages/{m}"), Some(t), None).await.0
            }
            Action::PinMessage => {
                let m = post(app, &self.owner, c).await;
                send(app, "PUT", &format!("/api/messages/{m}/pin"), Some(t), None).await.0
            }
            Action::CreateInvite => send(app, "POST", &format!("/api/servers/{s}/invites"), Some(t), Some(json!({ "kind": "token" }))).await.0,
            Action::Send => send(app, "POST", &format!("/api/channels/{c}/messages"), Some(t), Some(json!({ "ciphertext": b64(b"hi") }))).await.0,
            Action::Read => send(app, "GET", &format!("/api/channels/{c}/messages"), Some(t), None).await.0,
            Action::Attach => {
                let blob = crate::basics_tests::upload(app, t, b"file", None).await;
                send(app, "POST", &format!("/api/channels/{c}/messages"), Some(t), Some(json!({ "ciphertext": b64(b"f"), "blob_ids": [blob] }))).await.0
            }
            Action::React => {
                let m = post(app, &self.owner, c).await;
                let hash = self.fresh("h");
                send(app, "POST", &format!("/api/messages/{m}/reactions"), Some(t), Some(json!({ "emoji_ciphertext": b64(b"e"), "emoji_hash": hash }))).await.0
            }
            Action::ConnectVoice => send(app, "POST", &format!("/api/channels/{}/voice-token", self.voice), Some(t), None).await.0,
            Action::Speak => {
                let (status, body) = send(app, "POST", &format!("/api/channels/{}/voice-token", self.voice), Some(t), None).await;
                assert_eq!(status, StatusCode::OK, "Connect is everyone's here: {body}");
                if can_publish(&body) { StatusCode::OK } else { StatusCode::FORBIDDEN }
            }
        }
    }

    async fn set_everyone(&self, permissions: i64) {
        let (status, res) = send(&self.app, "PATCH", &format!("/api/roles/{}", self.everyone), Some(&self.owner), Some(json!({ "permissions": permissions }))).await;
        assert_eq!(status, StatusCode::OK, "{res}");
    }
}

/// The table: for every bit, refused without the role → allowed with it → refused once it is
/// taken away. The role is made as the apps make it (no position) and the change is announced.
#[tokio::test]
async fn every_permission_works_through_a_role_and_stops_when_it_is_taken_away() {
    for (name, bit, actions) in table() {
        let w = World::new().await;
        // The default role keeps what it normally has, minus the bit under test, so the bit can
        // only come from the role. (Speak needs Connect; Attach needs Send and Read.)
        w.set_everyone(DEFAULT_PERMISSIONS & !bit).await;
        for &a in &actions {
            assert_eq!(w.attempt(a).await, StatusCode::FORBIDDEN, "{name}: {a:?} allowed without the role");
        }

        let (role_id, position) = role(&w.app, &w.owner, &w.server, bit, None).await;
        assert_eq!(position, crate::structure::DEFAULT_ROLE_POSITION, "{name}: a role made without a position ranks above members");
        let mut bus = w.state.rt.subscribe();
        let (status, res) = send(&w.app, "PUT", &format!("/api/servers/{}/members/{}/roles/{role_id}", w.server, w.tester_id), Some(&w.owner), None).await;
        assert_eq!(status, StatusCode::OK, "{name}: {res}");
        assert_eq!(events(&mut bus, &w.server), ["roles_changed", "channels_changed"], "{name}: assignment announced");
        for &a in &actions {
            let got = w.attempt(a).await;
            assert!(got == StatusCode::OK, "{name}: {a:?} refused with the role ({got})");
        }

        events(&mut bus, &w.server); // what the actions themselves announced
        let (status, res) = send(&w.app, "DELETE", &format!("/api/servers/{}/members/{}/roles/{role_id}", w.server, w.tester_id), Some(&w.owner), None).await;
        assert_eq!(status, StatusCode::OK, "{name}: {res}");
        assert_eq!(events(&mut bus, &w.server), ["roles_changed", "channels_changed"], "{name}: removal announced");
        for &a in &actions {
            assert_eq!(w.attempt(a).await, StatusCode::FORBIDDEN, "{name}: {a:?} still allowed after the role was taken away");
        }
    }
}

/// Editing a role someone already holds takes effect for them at once: adding Manage Channels to
/// it lets them create a channel; taking it off stops them. Edits are announced; a rename alone
/// cannot move channel access, so it says only `roles_changed`.
#[tokio::test]
async fn editing_a_held_role_takes_effect_and_is_announced() {
    let w = World::new().await;
    let (role_id, _) = role(&w.app, &w.owner, &w.server, 0, None).await;
    assign(&w, &role_id).await;
    assert_eq!(w.attempt(Action::CreateChannel).await, StatusCode::FORBIDDEN);

    let mut bus = w.state.rt.subscribe();
    let path = format!("/api/roles/{role_id}");
    let patch = |body: Value| send(&w.app, "PATCH", &path, Some(&w.owner), Some(body));
    assert_eq!(patch(json!({ "permissions": MANAGE_CHANNELS })).await.0, StatusCode::OK);
    assert_eq!(events(&mut bus, &w.server), ["roles_changed", "channels_changed"]);
    assert_eq!(w.attempt(Action::CreateChannel).await, StatusCode::OK);
    events(&mut bus, &w.server);

    assert_eq!(patch(json!({ "name_ciphertext": b64(b"Mods"), "color": "#00ffcc" })).await.0, StatusCode::OK);
    assert_eq!(events(&mut bus, &w.server), ["roles_changed"], "a rename does not move channel access");
    let (_, roles) = send(&w.app, "GET", &format!("/api/servers/{}/roles", w.server), Some(&w.tester), None).await;
    let listed = roles["roles"].as_array().unwrap().iter().find(|r| r["role_id"] == role_id.as_str()).unwrap().clone();
    assert_eq!((listed["color"].as_str(), listed["name_ciphertext"].as_str()), (Some("#00ffcc"), Some(b64(b"Mods").as_str())));

    assert_eq!(patch(json!({ "permissions": 0 })).await.0, StatusCode::OK);
    assert_eq!(w.attempt(Action::CreateChannel).await, StatusCode::FORBIDDEN);

    // Deleting a held role takes its powers with it, announced.
    assert_eq!(patch(json!({ "permissions": KICK_MEMBERS })).await.0, StatusCode::OK);
    assert_eq!(w.attempt(Action::Kick).await, StatusCode::OK);
    events(&mut bus, &w.server);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/roles/{role_id}"), Some(&w.owner), None).await.0, StatusCode::OK);
    assert_eq!(events(&mut bus, &w.server), ["roles_changed", "channels_changed"]);
    assert_eq!(w.attempt(Action::Kick).await, StatusCode::FORBIDDEN);
}

/// Channel overrides narrow a role in one channel: a denial of Manage Channels on the manager's
/// role keeps them from renaming or deleting THAT channel only, a denial of Send on @everyone
/// stops their posts there only, and a private channel they are kept out of is not theirs to
/// rename or delete. Renames and deletions are announced (`channels_changed`).
#[tokio::test]
async fn channel_overrides_deny_in_that_channel_only() {
    let w = World::new().await;
    let (role_id, _) = role(&w.app, &w.owner, &w.server, MANAGE_CHANNELS, None).await;
    assign(&w, &role_id).await;
    let guarded = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let other = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let rename = |ch: String| {
        let (app, t) = (w.app.clone(), w.tester.clone());
        async move { send(&app, "PATCH", &format!("/api/channels/{ch}"), Some(&t), Some(json!({ "name_ciphertext": b64(b"x") }))).await.0 }
    };
    let set_override = |ch: String, target: Value, allow: i64, deny: i64| {
        let (app, owner) = (w.app.clone(), w.owner.clone());
        async move {
            let mut body = target;
            body["allow"] = json!(allow);
            body["deny"] = json!(deny);
            send(&app, "PUT", &format!("/api/channels/{ch}/overrides"), Some(&owner), Some(body)).await.0
        }
    };

    let mut bus = w.state.rt.subscribe();
    assert_eq!(rename(guarded.clone()).await, StatusCode::OK);
    assert_eq!(events(&mut bus, &w.server), ["channels_changed"], "a rename is announced");
    assert_eq!(set_override(guarded.clone(), json!({ "role_id": role_id }), 0, MANAGE_CHANNELS).await, StatusCode::OK);
    assert_eq!(rename(guarded.clone()).await, StatusCode::FORBIDDEN, "denied in this channel");
    assert_eq!(send(&w.app, "DELETE", &format!("/api/channels/{guarded}"), Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(rename(other.clone()).await, StatusCode::OK, "still a manager everywhere else");

    // Send denied to @everyone in one channel.
    let post_in = |ch: String| {
        let (app, t) = (w.app.clone(), w.tester.clone());
        async move { send(&app, "POST", &format!("/api/channels/{ch}/messages"), Some(&t), Some(json!({ "ciphertext": b64(b"m") }))).await.0 }
    };
    assert_eq!(set_override(guarded.clone(), json!({ "role_id": w.everyone }), 0, SEND_MESSAGES).await, StatusCode::OK);
    assert_eq!(post_in(guarded.clone()).await, StatusCode::FORBIDDEN);
    assert_eq!(post_in(other.clone()).await, StatusCode::OK);
    // …given back to this one member by a member override (applied last).
    assert_eq!(set_override(guarded.clone(), json!({ "user_id": w.tester_id }), SEND_MESSAGES, 0).await, StatusCode::OK);
    assert_eq!(post_in(guarded.clone()).await, StatusCode::OK);

    // A private channel the manager is kept out of: no rename, no delete.
    let private = channel_of(&w.app, &w.owner, &w.server, "text").await;
    assert_eq!(set_override(private.clone(), json!({ "role_id": w.everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert_eq!(rename(private.clone()).await, StatusCode::FORBIDDEN);
    events(&mut bus, &w.server);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/channels/{other}"), Some(&w.tester), None).await.0, StatusCode::OK);
    assert_eq!(events(&mut bus, &w.server), ["channels_changed"], "a deletion is announced");
}

/// Where a role made without a position lands: at the bottom ranked position for the owner and
/// for a manager above it, and at 0 (no rank) for a manager AT the bottom rank, who may not make
/// a role level with themselves. Such a manager can still hand that role to a plain member, and
/// can kick a plain member, but not someone level with them.
#[tokio::test]
async fn a_role_made_without_a_position_and_the_ranks_that_follow() {
    let w = World::new().await;
    let (mods, position) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES | KICK_MEMBERS, None).await;
    assert_eq!(position, 1);
    assign(&w, &mods).await;
    let (status, made) = send(&w.app, "POST", &format!("/api/servers/{}/roles", w.server), Some(&w.tester), Some(json!({ "name_ciphertext": b64(b"m") }))).await;
    assert_eq!((status, made["position"].as_i64()), (StatusCode::OK, Some(0)), "{made}");
    assert_eq!(w.attempt(Action::AssignRole).await, StatusCode::OK);
    assert_eq!(w.attempt(Action::Kick).await, StatusCode::OK);
    // A peer at the same rank is out of reach.
    let peer = w.target().await;
    assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{peer}/roles/{mods}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/servers/{}/members/{peer}", w.server), Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    // Moved up, the manager makes ranked roles below themselves.
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{mods}"), Some(&w.owner), Some(json!({ "position": 5 }))).await.0, StatusCode::OK);
    let (_, made) = send(&w.app, "POST", &format!("/api/servers/{}/roles", w.server), Some(&w.tester), Some(json!({ "name_ciphertext": b64(b"m") }))).await;
    assert_eq!(made["position"].as_i64(), Some(1));
    // An explicit position is still honored, and still checked.
    assert_eq!(role(&w.app, &w.owner, &w.server, 0, Some(0)).await.1, 0);
    let (status, _) = send(&w.app, "POST", &format!("/api/servers/{}/roles", w.server), Some(&w.tester), Some(json!({ "name_ciphertext": b64(b"m"), "position": 5 }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// The 0025 migration: in a server with roles the apps made before (position 0), EVERY
/// non-default role moves up by one, so the old ones gain a rank and no two roles that were
/// apart become level (position orders whose channel overrides apply last). A server with no
/// role at 0 is left alone; the default role stays at 0.
#[tokio::test]
async fn old_unranked_roles_gain_a_rank_and_the_order_is_kept() {
    let w = World::new().await;
    let (old, _) = role(&w.app, &w.owner, &w.server, KICK_MEMBERS, Some(0)).await;
    let (one, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    let (three, _) = role(&w.app, &w.owner, &w.server, 0, Some(3)).await;
    assign(&w, &old).await;
    assert_eq!(w.attempt(Action::Kick).await, StatusCode::FORBIDDEN, "the bug: rank 0 acts on nobody");
    // Another server whose roles are all ranked already.
    let (status, made) = send(&w.app, "POST", "/api/servers", Some(&w.owner), Some(json!({ "name_ciphertext": b64(b"other") }))).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let other = made["server_id"].as_str().unwrap().to_string();
    let (o1, _) = role(&w.app, &w.owner, &other, 0, Some(1)).await;
    let (o2, _) = role(&w.app, &w.owner, &other, 0, Some(2)).await;

    let sql = include_str!("../migrations/0025_ranked_role_default.sql").lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n");
    assert_eq!(sql, include_str!("../migrations-postgres/0025_ranked_role_default.sql").lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n"), "one statement on both databases");
    sqlx::query(&sql).execute(&w.state.db).await.unwrap();

    let position = |id: String| {
        let db = w.state.db.clone();
        async move { sqlx::query_scalar::<_, i64>("SELECT position FROM roles WHERE id = $1").bind(id).fetch_one(&db).await.unwrap() }
    };
    assert_eq!(position(w.everyone.clone()).await, 0, "the default role stays");
    assert_eq!(position(w.flat_role.clone()).await, 1);
    assert_eq!(position(old.clone()).await, 1);
    assert_eq!(position(one).await, 2, "a role that was above the old ones stays above them");
    assert_eq!(position(three).await, 4);
    assert_eq!((position(o1).await, position(o2).await), (1, 2), "a server with no role at 0 is left alone");
    assert_eq!(w.attempt(Action::Kick).await, StatusCode::OK);
}

/// 0.56.3 review: below administrator an override never grants what the caller lacks IN THAT
/// CHANNEL, and never touches Manage Channels (as with Read, Send and Connect): not by a new
/// override, not by rewriting one that holds it, not by assigning a role that carries one.
#[tokio::test]
async fn an_override_never_widens_what_a_manager_has_in_the_channel() {
    let w = World::new().await;
    let (manager, _) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES | KICK_MEMBERS | MANAGE_CHANNELS, Some(5)).await;
    assign(&w, &manager).await;
    let (lower, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    let guarded = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let open = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let put = |token: String, ch: String, role_id: String, allow: i64, deny: i64| {
        let app = w.app.clone();
        async move {
            send(&app, "PUT", &format!("/api/channels/{ch}/overrides"), Some(&token), Some(json!({ "role_id": role_id, "allow": allow, "deny": deny }))).await.0
        }
    };
    // The owner takes Kick away from the manager's role in one channel.
    assert_eq!(put(w.owner.clone(), guarded.clone(), manager.clone(), 0, KICK_MEMBERS).await, StatusCode::OK);
    // There the manager may not give Kick to anyone; elsewhere they may.
    assert_eq!(put(w.tester.clone(), guarded.clone(), lower.clone(), KICK_MEMBERS, 0).await, StatusCode::FORBIDDEN, "granted a bit they lack here");
    assert_eq!(put(w.tester.clone(), open.clone(), lower.clone(), KICK_MEMBERS, 0).await, StatusCode::OK);
    // Manage Channels: never allowed or denied by a manager, though they hold it.
    assert_eq!(put(w.tester.clone(), open.clone(), lower.clone(), KICK_MEMBERS | MANAGE_CHANNELS, 0).await, StatusCode::FORBIDDEN);
    assert_eq!(put(w.tester.clone(), open.clone(), lower.clone(), 0, MANAGE_CHANNELS).await, StatusCode::FORBIDDEN);
    // An override the owner wrote with it is not theirs to rewrite or clear…
    let (other_lower, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(put(w.owner.clone(), open.clone(), other_lower.clone(), MANAGE_CHANNELS, 0).await, StatusCode::OK);
    assert_eq!(put(w.tester.clone(), open.clone(), other_lower.clone(), KICK_MEMBERS, 0).await, StatusCode::FORBIDDEN);
    assert_eq!(put(w.tester.clone(), open.clone(), other_lower.clone(), 0, 0).await, StatusCode::FORBIDDEN);
    // …and a role carrying it is not theirs to hand out or take back.
    let who = w.target().await;
    assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{who}/roles/{other_lower}", w.server), Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{who}/roles/{other_lower}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/servers/{}/members/{who}/roles/{other_lower}", w.server), Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    // The owner and administrators are not limited.
    assert_eq!(put(w.owner.clone(), guarded, lower, MANAGE_CHANNELS | KICK_MEMBERS, 0).await, StatusCode::OK);
}

/// 0.56.3 review, the routes around the override check: below administrator, rewriting an
/// override may not lift a denial or drop an allow of a bit the caller lacks in that channel
/// (lifting a deny is a grant; dropping an allow strips a right they never held), and a role
/// whose overrides move such a bit is not theirs to assign, remove, reorder or delete.
#[tokio::test]
async fn no_route_moves_a_bit_the_manager_lacks_in_the_channel() {
    let w = World::new().await;
    let (manager, _) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES | KICK_MEMBERS, Some(5)).await;
    assign(&w, &manager).await;
    let guarded = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let open = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let put = |token: String, ch: String, role_id: String, allow: i64, deny: i64| {
        let app = w.app.clone();
        async move {
            send(&app, "PUT", &format!("/api/channels/{ch}/overrides"), Some(&token), Some(json!({ "role_id": role_id, "allow": allow, "deny": deny }))).await.0
        }
    };
    // Kick is the manager's everywhere but `guarded`.
    assert_eq!(put(w.owner.clone(), guarded.clone(), manager.clone(), 0, KICK_MEMBERS).await, StatusCode::OK);

    // A denial of Kick the owner set on a lower role in `guarded`: not the manager's to lift…
    let (denied, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(put(w.owner.clone(), guarded.clone(), denied.clone(), 0, KICK_MEMBERS).await, StatusCode::OK);
    assert_eq!(put(w.tester.clone(), guarded.clone(), denied.clone(), 0, 0).await, StatusCode::FORBIDDEN, "lifting a deny is a grant");
    // …an allow of Kick there not theirs to drop, nor a new deny of it to add.
    let (allowed, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(put(w.owner.clone(), guarded.clone(), allowed.clone(), KICK_MEMBERS, 0).await, StatusCode::OK);
    assert_eq!(put(w.tester.clone(), guarded.clone(), allowed.clone(), 0, 0).await, StatusCode::FORBIDDEN, "dropping an allow they lack");
    let (plain, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(put(w.tester.clone(), guarded.clone(), plain.clone(), 0, KICK_MEMBERS).await, StatusCode::FORBIDDEN, "denying a bit they lack here");
    // Where they hold Kick, the same moves are theirs.
    assert_eq!(put(w.owner.clone(), open.clone(), denied.clone(), 0, KICK_MEMBERS).await, StatusCode::OK);
    assert_eq!(put(w.tester.clone(), open.clone(), denied.clone(), 0, 0).await, StatusCode::OK);

    // A role carrying an override of Kick in `guarded`: not assigned, removed, moved or deleted
    // by the manager…
    let who = w.target().await;
    let path = |r: &str| format!("/api/servers/{}/members/{who}/roles/{r}", w.server);
    assert_eq!(send(&w.app, "PUT", &path(&allowed), Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "PUT", &path(&allowed), Some(&w.owner), None).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "DELETE", &path(&allowed), Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{allowed}"), Some(&w.tester), Some(json!({ "position": 2 }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/roles/{allowed}"), Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    // …while one whose overrides stay within what they hold is.
    let (fine, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(put(w.owner.clone(), open.clone(), fine.clone(), KICK_MEMBERS, 0).await, StatusCode::OK);
    assert_eq!(send(&w.app, "PUT", &path(&fine), Some(&w.tester), None).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "DELETE", &path(&fine), Some(&w.tester), None).await.0, StatusCode::OK);
}

/// 0.56.3 review, third route: a manager who holds Kick server-wide but is denied it in one
/// channel must not get it into that channel through a role: not by making one, editing one or
/// @everyone, nor by handing one out or taking one back. A denial that binds everyone there
/// (@everyone's override, a private channel) is different: a role cannot get past it, so a role
/// carrying Read stays the manager's to make.
#[tokio::test]
async fn a_channel_denial_cannot_be_routed_around_through_a_role() {
    let w = World::new().await;
    let (manager, _) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES | KICK_MEMBERS, Some(5)).await;
    assign(&w, &manager).await;
    let denied_here = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let put_override = |ch: String, target: Value, allow: i64, deny: i64| {
        let (app, owner) = (w.app.clone(), w.owner.clone());
        async move {
            let mut body = target;
            body["allow"] = json!(allow);
            body["deny"] = json!(deny);
            send(&app, "PUT", &format!("/api/channels/{ch}/overrides"), Some(&owner), Some(body)).await.0
        }
    };
    assert_eq!(put_override(denied_here.clone(), json!({ "role_id": manager }), 0, KICK_MEMBERS).await, StatusCode::OK);
    let make = |permissions: i64| {
        let (app, t, srv) = (w.app.clone(), w.tester.clone(), w.server.clone());
        async move { send(&app, "POST", &format!("/api/servers/{srv}/roles"), Some(&t), Some(json!({ "name_ciphertext": b64(b"r"), "permissions": permissions }))).await.0 }
    };
    // Make a role with Kick: refused. With nothing: fine.
    assert_eq!(make(KICK_MEMBERS).await, StatusCode::FORBIDDEN, "the reported route");
    assert_eq!(make(0).await, StatusCode::OK);
    // Hand out (or take back) a role with Kick the owner made: refused.
    let (kickers, _) = role(&w.app, &w.owner, &w.server, KICK_MEMBERS, Some(1)).await;
    let who = w.target().await;
    let member_role = format!("/api/servers/{}/members/{who}/roles/{kickers}", w.server);
    assert_eq!(send(&w.app, "PUT", &member_role, Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "PUT", &member_role, Some(&w.owner), None).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "DELETE", &member_role, Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/roles/{kickers}"), Some(&w.tester), None).await.0, StatusCode::FORBIDDEN);
    // Edit a role, or @everyone, to carry Kick: refused. A rename stays fine.
    let (plain, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{plain}"), Some(&w.tester), Some(json!({ "permissions": KICK_MEMBERS }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{plain}"), Some(&w.tester), Some(json!({ "name_ciphertext": b64(b"n") }))).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{}", w.everyone), Some(&w.tester), Some(json!({ "permissions": DEFAULT_PERMISSIONS | KICK_MEMBERS }))).await.0, StatusCode::FORBIDDEN);

    // A private channel (Read denied to @everyone) keeps the manager out, and a role cannot
    // get anyone past that denial: a role carrying Read is still theirs to make…
    let private = channel_of(&w.app, &w.owner, &w.server, "text").await;
    assert_eq!(put_override(private.clone(), json!({ "role_id": w.everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert_eq!(make(READ_MESSAGES | SEND_MESSAGES).await, StatusCode::OK);
    // …but Read denied to the manager alone (an override on them) is theirs only: refused.
    let open = channel_of(&w.app, &w.owner, &w.server, "text").await;
    assert_eq!(put_override(open, json!({ "user_id": w.tester_id }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert_eq!(make(READ_MESSAGES).await, StatusCode::FORBIDDEN);
}

/// 0.56.3 review, F1: a write to a role object needs outranking everyone who holds it. The owner
/// denies Attach Files and Add Reactions in a channel on a role (`mute`) the manager holds; the
/// manager's second account, given a role by the manager, may not clear that override, edit
/// `mute`, or delete it.
#[tokio::test]
async fn a_second_account_cannot_lift_a_denial_on_a_role_the_manager_holds() {
    let w = World::new().await;
    let x = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let (manager, _) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES, Some(5)).await;
    let (mute, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assign(&w, &manager).await;
    assign(&w, &mute).await;
    assert_eq!(ovr(&w, &w.owner, &x, json!({ "role_id": mute }), 0, ATTACH_FILES | ADD_REACTIONS).await, StatusCode::OK);
    assert_eq!(eff(&w, &w.tester_id, &x).await & (ATTACH_FILES | ADD_REACTIONS), 0);
    // The manager makes a role and gives it to their second account.
    let (status, made) = send(&w.app, "POST", &format!("/api/servers/{}/roles", w.server), Some(&w.tester), Some(json!({ "name_ciphertext": b64(b"alt"), "permissions": MANAGE_ROLES, "position": 3 }))).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let alt_role = made["role_id"].as_str().unwrap().to_string();
    let (alt_id, alt) = member(&w.app, &w.owner, &w.server, "alt").await;
    assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{alt_id}/roles/{alt_role}", w.server), Some(&w.tester), None).await.0, StatusCode::OK);
    // The second account cannot touch `mute`: the manager holds it and outranks them.
    assert_eq!(ovr(&w, &alt, &x, json!({ "role_id": mute }), 0, 0).await, StatusCode::FORBIDDEN, "cleared the owner's denial");
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{mute}"), Some(&alt), Some(json!({ "name_ciphertext": b64(b"m") }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/roles/{mute}"), Some(&alt), None).await.0, StatusCode::FORBIDDEN, "deleted the role carrying the denial");
    // Nor can the manager themselves (they hold it).
    assert_eq!(ovr(&w, &w.tester, &x, json!({ "role_id": mute }), 0, 0).await, StatusCode::FORBIDDEN);
    assert_eq!(eff(&w, &w.tester_id, &x).await & (ATTACH_FILES | ADD_REACTIONS), 0, "the denial still holds");
}

/// F2: a junior manager may not strip a senior through a low role the senior also holds, and
/// below administrator @everyone (held by everyone) may only gain bits. Two administrators are
/// equals: neither edits or deletes the role that makes the other one; an override on a role an
/// administrator holds binds no administrator, so it stays allowed.
#[tokio::test]
async fn a_junior_cannot_act_on_a_senior_through_a_shared_role_or_everyone() {
    let w = World::new().await;
    let x = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let (junior, _) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES | MANAGE_MESSAGES, Some(5)).await;
    assign(&w, &junior).await;
    let (senior_id, _) = member(&w.app, &w.owner, &w.server, "senior").await;
    let (senior_role, _) = role(&w.app, &w.owner, &w.server, MANAGE_MESSAGES | MANAGE_ROLES, Some(8)).await;
    let (low, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    for r in [&senior_role, &low] {
        assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{senior_id}/roles/{r}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    }
    assert_eq!(ovr(&w, &w.tester, &x, json!({ "role_id": low }), 0, MANAGE_MESSAGES | ATTACH_FILES).await, StatusCode::FORBIDDEN, "stripped the senior through a shared role");
    assert_eq!(ovr(&w, &w.tester, &x, json!({ "user_id": senior_id }), 0, MANAGE_MESSAGES).await, StatusCode::FORBIDDEN, "the member route, as before");
    assert_ne!(eff(&w, &senior_id, &x).await & MANAGE_MESSAGES, 0);
    // A low role only juniors hold stays the junior's to act on.
    let (lowest, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(ovr(&w, &w.tester, &x, json!({ "role_id": lowest }), 0, ATTACH_FILES).await, StatusCode::OK);
    // @everyone: adding is fine, taking away is not (it would reach the senior).
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{}", w.everyone), Some(&w.tester), Some(json!({ "permissions": DEFAULT_PERMISSIONS & !ATTACH_FILES }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{}", w.everyone), Some(&w.tester), Some(json!({ "permissions": DEFAULT_PERMISSIONS | MANAGE_MESSAGES }))).await.0, StatusCode::OK);

    // Two administrators.
    let (a1_id, a1) = member(&w.app, &w.owner, &w.server, "admin1").await;
    let (a2_id, _) = member(&w.app, &w.owner, &w.server, "admin2").await;
    let (r1, _) = role(&w.app, &w.owner, &w.server, ADMINISTRATOR, Some(2)).await;
    let (r2, _) = role(&w.app, &w.owner, &w.server, ADMINISTRATOR, Some(2)).await;
    let (staff, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    for (who, r) in [(&a1_id, &r1), (&a2_id, &r2), (&a2_id, &staff)] {
        assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{who}/roles/{r}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    }
    assert_eq!(send(&w.app, "DELETE", &format!("/api/roles/{r2}"), Some(&a1), None).await.0, StatusCode::FORBIDDEN, "demoted a peer administrator");
    assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{r2}"), Some(&a1), Some(json!({ "permissions": 0 }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(ovr(&w, &a1, &x, json!({ "role_id": staff }), 0, ATTACH_FILES).await, StatusCode::OK, "an override binds no administrator");
    assert_eq!(send(&w.app, "DELETE", &format!("/api/roles/{r2}"), Some(&w.owner), None).await.0, StatusCode::OK, "the owner may");
}

/// The owner's decision: an administrator may rename and recolor a role whoever holds it —
/// themselves, another administrator, the owner. Nothing else of it: not its permissions or
/// position (sent as they are, they change nothing), not its deletion. Nor anyone below.
#[tokio::test]
async fn an_administrator_may_rename_and_recolor_any_role() {
    let w = World::new().await;
    let (a1_id, a1) = member(&w.app, &w.owner, &w.server, "admin1").await;
    let (a2_id, _) = member(&w.app, &w.owner, &w.server, "admin2").await;
    let owner_id: String = sqlx::query_scalar("SELECT owner_id FROM servers WHERE id = $1").bind(&w.server).fetch_one(&w.state.db).await.unwrap();
    let (mine, _) = role(&w.app, &w.owner, &w.server, ADMINISTRATOR, Some(4)).await;
    let (peers, _) = role(&w.app, &w.owner, &w.server, ADMINISTRATOR, Some(4)).await;
    let (owners, _) = role(&w.app, &w.owner, &w.server, MANAGE_MESSAGES, Some(3)).await;
    let (shared, _) = role(&w.app, &w.owner, &w.server, MANAGE_MESSAGES, Some(2)).await;
    for (who, r) in [(&a1_id, &mine), (&a2_id, &peers), (&owner_id, &owners), (&a1_id, &shared), (&a2_id, &shared), (&owner_id, &shared)] {
        assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{who}/roles/{r}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    }
    // An override on it changes nothing for an administrator.
    let x = channel_of(&w.app, &w.owner, &w.server, "text").await;
    assert_eq!(ovr(&w, &w.owner, &x, json!({ "role_id": shared }), 0, READ_MESSAGES).await, StatusCode::OK);
    let patch = |who: &str, r: &str, body: Value| {
        let (app, who, path) = (w.app.clone(), who.to_string(), format!("/api/roles/{r}"));
        async move { send(&app, "PATCH", &path, Some(&who), Some(body)).await.0 }
    };
    let now = |r: &str| {
        let (db, r) = (w.state.db.clone(), r.to_string());
        async move { sqlx::query_as::<_, (Vec<u8>, Option<String>, i64, i64)>("SELECT name_ciphertext, color, permissions, position FROM roles WHERE id = $1").bind(r).fetch_one(&db).await.unwrap() }
    };
    for (r, permissions, position) in [(&mine, ADMINISTRATOR, 4), (&peers, ADMINISTRATOR, 4), (&owners, MANAGE_MESSAGES, 3), (&shared, MANAGE_MESSAGES, 2)] {
        assert_eq!(patch(&a1, r, json!({ "name_ciphertext": b64(b"named") })).await, StatusCode::OK);
        assert_eq!(patch(&a1, r, json!({ "color": "#112233" })).await, StatusCode::OK);
        assert_eq!(now(r).await, (b"named".to_vec(), Some("#112233".into()), permissions, position));
        // The whole role, as it is.
        assert_eq!(patch(&a1, r, json!({ "name_ciphertext": b64(b"whole"), "color": "#445566", "permissions": permissions, "position": position })).await, StatusCode::OK);
        let whole = (b"whole".to_vec(), Some("#445566".to_string()), permissions, position);
        assert_eq!(now(r).await, whole);
        // Anything else with it, or alone: all of it refused.
        for more in [json!({ "permissions": permissions | MANAGE_ROLES }), json!({ "permissions": 0 }), json!({ "position": position - 1 }), json!({ "permissions": permissions, "position": position - 1 }), json!({ "permissions": 0, "position": position })] {
            assert_eq!(patch(&a1, r, more.clone()).await, StatusCode::FORBIDDEN, "{more}");
            let mut body = more;
            body["name_ciphertext"] = json!(b64(b"sneaked"));
            body["color"] = json!("#000000");
            assert_eq!(patch(&a1, r, body.clone()).await, StatusCode::FORBIDDEN, "{body}");
        }
        assert_eq!(now(r).await, whole, "a refused edit changed something");
        assert_eq!(send(&w.app, "DELETE", &format!("/api/roles/{r}"), Some(&a1), None).await.0, StatusCode::FORBIDDEN);
    }

    // Below administrator: not a role they hold, nor one a peer or senior holds, as before.
    let (manager, _) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES | MANAGE_MESSAGES, Some(5)).await;
    let (peer_id, _) = member(&w.app, &w.owner, &w.server, "peer").await;
    let (held, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    let (peer_held, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    for (who, r) in [(&w.tester_id, &manager), (&peer_id, &manager), (&w.tester_id, &held), (&peer_id, &peer_held)] {
        assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{who}/roles/{r}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    }
    for r in [&held, &peer_held, &owners, &shared] {
        for body in [json!({ "name_ciphertext": b64(b"n") }), json!({ "color": "#000000" }), json!({ "name_ciphertext": b64(b"n"), "permissions": now(r).await.2, "position": now(r).await.3 })] {
            assert_eq!(patch(&w.tester, r, body.clone()).await, StatusCode::FORBIDDEN, "{body}");
        }
    }
}

/// Whether an edit only renames is judged by the role as it is when written: permissions or a
/// position that were the role's when sent, and no longer are, are a change — not a way to put
/// back what the owner just took away.
#[tokio::test]
async fn a_rename_is_judged_by_the_role_as_it_is_when_written() {
    let w = World::new().await;
    let (a1_id, a1) = member(&w.app, &w.owner, &w.server, "admin1").await;
    let (boss, _) = role(&w.app, &w.owner, &w.server, ADMINISTRATOR, Some(4)).await;
    let (staff, _) = role(&w.app, &w.owner, &w.server, MANAGE_MESSAGES, Some(2)).await;
    for r in [&boss, &staff] {
        assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{a1_id}/roles/{r}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    }
    for (owners_edit, kept) in [(json!({ "permissions": 0 }), (0, 2)), (json!({ "permissions": MANAGE_MESSAGES, "position": 1 }), (MANAGE_MESSAGES, 1))] {
        let (permissions, position): (i64, i64) = sqlx::query_as("SELECT permissions, position FROM roles WHERE id = $1").bind(&staff).fetch_one(&w.state.db).await.unwrap();
        let pause = crate::structure::pause::next("update_role: before the transaction", &staff);
        let edit = {
            let (app, a1, path) = (w.app.clone(), a1.clone(), format!("/api/roles/{staff}"));
            let body = json!({ "name_ciphertext": b64(b"late"), "permissions": permissions, "position": position });
            tokio::spawn(async move { send(&app, "PATCH", &path, Some(&a1), Some(body)).await.0 })
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), pause.reached.notified()).await.expect("the edit never got to the point");
        assert_eq!(send(&w.app, "PATCH", &format!("/api/roles/{staff}"), Some(&w.owner), Some(owners_edit)).await.0, StatusCode::OK);
        pause.go.notify_one();
        assert_eq!(edit.await.unwrap(), StatusCode::FORBIDDEN);
        let now: (Vec<u8>, i64, i64) = sqlx::query_as("SELECT name_ciphertext, permissions, position FROM roles WHERE id = $1").bind(&staff).fetch_one(&w.state.db).await.unwrap();
        assert_ne!(now.0, b"late".to_vec());
        assert_eq!((now.1, now.2), kept, "a stale edit put back what the owner changed");
    }
}

/// F3: a channel override denying Manage Roles to the caller is honored by the override route.
/// F6: Administrator is never set by an override; a channel is made only in a category of its
/// own server.
#[tokio::test]
async fn manage_roles_denied_in_a_channel_and_override_hardening() {
    let w = World::new().await;
    let (manager, _) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES | MANAGE_MESSAGES, Some(5)).await;
    assign(&w, &manager).await;
    let x = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let y = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let (low, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(ovr(&w, &w.owner, &x, json!({ "role_id": manager }), 0, MANAGE_ROLES).await, StatusCode::OK);
    assert_eq!(ovr(&w, &w.tester, &x, json!({ "role_id": low }), 0, ATTACH_FILES | MANAGE_MESSAGES).await, StatusCode::FORBIDDEN);
    assert_eq!(ovr(&w, &w.tester, &y, json!({ "role_id": low }), 0, ATTACH_FILES | MANAGE_MESSAGES).await, StatusCode::OK);
    for (allow, deny) in [(ADMINISTRATOR, 0), (0, ADMINISTRATOR)] {
        assert_eq!(ovr(&w, &w.owner, &y, json!({ "role_id": low }), allow, deny).await, StatusCode::BAD_REQUEST);
    }
    let (status, other) = send(&w.app, "POST", "/api/servers", Some(&w.owner), Some(json!({ "name_ciphertext": b64(b"other") }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, cat) = send(&w.app, "POST", &format!("/api/servers/{}/categories", other["server_id"].as_str().unwrap()), Some(&w.owner), Some(json!({ "name_ciphertext": b64(b"c"), "position": 0 }))).await;
    assert_eq!(status, StatusCode::OK, "{cat}");
    let (status, _) = send(&w.app, "POST", &format!("/api/servers/{}/channels", w.server), Some(&w.owner), Some(json!({ "name_ciphertext": b64(b"c"), "category_id": cat["category_id"] }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "another server's category");
}

/// F4: every bit a member's roles denied in a channel stays denied after a kick and a rejoin
/// (it was Read, Send and Connect only).
#[tokio::test]
async fn role_denials_of_any_bit_survive_a_kick_and_rejoin() {
    let w = World::new().await;
    let x = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let (mute, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    let (target_id, target) = member(&w.app, &w.owner, &w.server, "muted").await;
    assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{target_id}/roles/{mute}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    assert_eq!(ovr(&w, &w.owner, &x, json!({ "role_id": mute }), 0, ATTACH_FILES | ADD_REACTIONS).await, StatusCode::OK);
    assert_eq!(eff(&w, &target_id, &x).await & (ATTACH_FILES | ADD_REACTIONS), 0);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/servers/{}/members/{target_id}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    let code = crate::audit_tests::invite(&w.app, &w.owner, &w.server, json!({ "kind": "token" })).await;
    assert_eq!(send(&w.app, "POST", &format!("/api/invites/{code}/accept"), Some(&target), None).await.0, StatusCode::OK);
    assert_eq!(eff(&w, &target_id, &x).await & (ATTACH_FILES | ADD_REACTIONS), 0, "the role's denial fell away with the kick");
    assert_ne!(eff(&w, &target_id, &x).await & READ_MESSAGES, 0, "and nothing else was taken");
}

/// Review of F3: a channel override ALLOWING Manage Roles never gives override authority to
/// someone without it server-wide (it can only narrow), and no manager hands Manage Roles out
/// through an override.
#[tokio::test]
async fn a_channel_allow_of_manage_roles_widens_nothing() {
    let w = World::new().await;
    let x = channel_of(&w.app, &w.owner, &w.server, "text").await;
    let (low, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    assert_eq!(ovr(&w, &w.owner, &x, json!({ "user_id": w.tester_id }), MANAGE_ROLES, 0).await, StatusCode::OK);
    assert_eq!(ovr(&w, &w.tester, &x, json!({ "role_id": low }), 0, ATTACH_FILES).await, StatusCode::FORBIDDEN);
    let (manager, _) = role(&w.app, &w.owner, &w.server, MANAGE_ROLES, Some(5)).await;
    let (mgr_id, mgr) = member(&w.app, &w.owner, &w.server, "mgr").await;
    assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{mgr_id}/roles/{manager}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
    assert_eq!(ovr(&w, &mgr, &x, json!({ "role_id": low }), MANAGE_ROLES, 0).await, StatusCode::FORBIDDEN, "handed out Manage Roles");
}

/// Review of F4: carrying every denied bit must never let the per-channel override cap block a
/// kick, a ban or a leave, nor lose the denial there: all of them go to `carried_denials`
/// (migration 0050), and become overrides again on rejoin where there is room (else stay there,
/// applied after every override).
#[tokio::test]
async fn denials_at_the_override_cap_survive_leave_kick_ban_and_rejoin() {
    let w = World::new().await;
    let (mute, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    let (filler, _) = role(&w.app, &w.owner, &w.server, 0, Some(1)).await;
    let mut channels = Vec::new();
    for _ in 0..3 {
        let ch = channel_of(&w.app, &w.owner, &w.server, "text").await;
        assert_eq!(ovr(&w, &w.owner, &ch, json!({ "role_id": mute }), 0, ATTACH_FILES | ADD_REACTIONS).await, StatusCode::OK);
        channels.push(ch);
    }
    let full = channels[0].clone();
    let fill = || async {
        let held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1").bind(&full).fetch_one(&w.state.db).await.unwrap();
        for _ in held..crate::structure::MAX_CHANNEL_OVERRIDES {
            sqlx::query("INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ($1, $2, $3, NULL, 0, 0, 0, 0)")
                .bind(crate::state::new_id())
                .bind(&full)
                .bind(&filler)
                .execute(&w.state.db)
                .await
                .unwrap();
        }
    };
    fill().await;
    let carried = |user: String| {
        let db = w.state.db.clone();
        async move { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM carried_denials WHERE user_id = $1").bind(user).fetch_one(&db).await.unwrap() }
    };
    let rejoin = |token: String| {
        let (app, owner, srv) = (w.app.clone(), w.owner.clone(), w.server.clone());
        async move {
            let code = crate::audit_tests::invite(&app, &owner, &srv, json!({ "kind": "token" })).await;
            assert_eq!(send(&app, "POST", &format!("/api/invites/{code}/accept"), Some(&token), None).await.0, StatusCode::OK);
        }
    };
    let blocked = ATTACH_FILES | ADD_REACTIONS;

    // Leave, kick and ban at the cap: each succeeds, and nothing is lost.
    for how in ["leave", "kick", "ban"] {
        let (id, token) = member(&w.app, &w.owner, &w.server, &w.fresh(how)).await;
        assert_eq!(send(&w.app, "PUT", &format!("/api/servers/{}/members/{id}/roles/{mute}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
        let (status, res) = match how {
            "leave" => send(&w.app, "DELETE", &format!("/api/servers/{}/members/{id}", w.server), Some(&token), None).await,
            "kick" => send(&w.app, "DELETE", &format!("/api/servers/{}/members/{id}", w.server), Some(&w.owner), None).await,
            _ => send(&w.app, "POST", &format!("/api/servers/{}/bans/{id}", w.server), Some(&w.owner), Some(json!({}))).await,
        };
        assert_eq!(status, StatusCode::OK, "{how} was blocked by the cap: {res}");
        let as_overrides: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_permission_overrides WHERE user_id = $1").bind(&id).fetch_one(&w.state.db).await.unwrap();
        assert_eq!((as_overrides, carried(id.clone()).await), (0, 3), "{how}: all carried, no override of someone who left stays");
        if how == "ban" {
            continue;
        }
        // Rejoin while the channel is still full: the denial still applies.
        rejoin(token.clone()).await;
        assert_eq!(carried(id.clone()).await, 1, "{how}: overrides again but for the full channel");
        assert_eq!(eff(&w, &id, &full).await & blocked, 0, "{how}: rejoined clean");
        assert_eq!(eff(&w, &id, &channels[1]).await & blocked, 0);
        assert_ne!(eff(&w, &id, &full).await & READ_MESSAGES, 0, "nothing else taken");
        // With room again, the next rejoin turns it back into an override.
        if how == "kick" {
            sqlx::query("DELETE FROM channel_permission_overrides WHERE role_id = $1").bind(&filler).execute(&w.state.db).await.unwrap();
            assert_eq!(send(&w.app, "DELETE", &format!("/api/servers/{}/members/{id}", w.server), Some(&w.owner), None).await.0, StatusCode::OK);
            rejoin(token).await;
            assert_eq!(carried(id.clone()).await, 0, "reapplied as an override");
            assert_eq!(eff(&w, &id, &full).await & blocked, 0);
            fill().await;
        }
    }
}

async fn eff(w: &World, user: &str, ch: &str) -> i64 {
    crate::structure::effective_permissions(&w.state, &w.server, user, Some(ch)).await.unwrap()
}

async fn ovr(w: &World, who: &str, ch: &str, mut body: Value, allow: i64, deny: i64) -> StatusCode {
    body["allow"] = json!(allow);
    body["deny"] = json!(deny);
    send(&w.app, "PUT", &format!("/api/channels/{ch}/overrides"), Some(who), Some(body)).await.0
}

// ---- helpers ----

async fn seed_livekit(state: &AppState) {
    for (name, value) in [("livekit_url", "wss://sfu.example.org"), ("livekit_api_key", "lk_testkey"), ("livekit_api_secret", "test-secret-value")] {
        sqlx::query("INSERT INTO instance_secrets (name, value, created_at) VALUES ($1, $2, 0)")
            .bind(name)
            .bind(value.as_bytes())
            .execute(&state.db)
            .await
            .unwrap();
    }
}

/// LiveKit's `video.canPublish` in a voice token's claims.
fn can_publish(body: &Value) -> bool {
    let token = body["token"].as_str().expect("a token");
    let claims = token.split('.').nth(1).expect("claims");
    let claims: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
    claims["video"]["canPublish"].as_bool().expect("canPublish")
}

async fn everyone_role(app: &Router, owner: &str, server: &str) -> String {
    let (_, roles) = send(app, "GET", &format!("/api/servers/{server}/roles"), Some(owner), None).await;
    roles["roles"].as_array().unwrap().iter().find(|r| r["is_default"] == true).unwrap()["role_id"].as_str().unwrap().to_string()
}

/// Make a role as the owner. `position: None` sends none, as the apps do. Returns (id, position).
async fn role(app: &Router, owner: &str, server: &str, permissions: i64, position: Option<i64>) -> (String, i64) {
    let mut body = json!({ "name_ciphertext": b64(b"role"), "permissions": permissions });
    if let Some(p) = position {
        body["position"] = json!(p);
    }
    let (status, res) = send(app, "POST", &format!("/api/servers/{server}/roles"), Some(owner), Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    (res["role_id"].as_str().unwrap().to_string(), res["position"].as_i64().unwrap())
}

async fn assign(w: &World, role_id: &str) {
    let (status, res) = send(&w.app, "PUT", &format!("/api/servers/{}/members/{}/roles/{role_id}", w.server, w.tester_id), Some(&w.owner), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

async fn channel_of(app: &Router, owner: &str, server: &str, kind: &str) -> String {
    let (status, res) = send(app, "POST", &format!("/api/servers/{server}/channels"), Some(owner), Some(json!({ "name_ciphertext": b64(b"c"), "type": kind }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    res["channel_id"].as_str().unwrap().to_string()
}

async fn post(app: &Router, token: &str, channel: &str) -> String {
    let (status, res) = send(app, "POST", &format!("/api/channels/{channel}/messages"), Some(token), Some(json!({ "ciphertext": b64(b"ct") }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    res["message_id"].as_str().unwrap().to_string()
}

/// The role and channel events published on `server`'s topic since the last look, in order.
fn events(bus: &mut tokio::sync::broadcast::Receiver<crate::rt::RtEvent>, server: &str) -> Vec<String> {
    let topic = crate::rt::server_topic(server);
    std::iter::from_fn(|| bus.try_recv().ok())
        .filter(|e| e.topic == topic)
        .filter_map(|e| serde_json::from_str::<Value>(&e.frame).ok()?["event"].as_str().map(str::to_string))
        .filter(|e| e == "roles_changed" || e == "channels_changed")
        .collect()
}
