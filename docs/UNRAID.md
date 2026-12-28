# Host Skwod on Unraid

This guide is for people who have an Unraid server and have never used Docker. At the end you
will have your own Skwod server running on Unraid: a private, end-to-end encrypted group chat with voice
and video calls, for you and your friends. Plan on about 20 minutes.

**What you are setting up.** Skwod has two parts:

- **The apps** (iPhone, Mac, Android) are what you and your friends chat in.
- **The server** keeps the scrambled messages and passes them between the apps. It can't read
  any of them. This guide puts the server on your Unraid box.

**What you don't need:** a domain name, port forwarding on your router, or an account with
anyone. Your friends' apps find your server by its *key*, which is a long random name it creates
for itself. You share it inside an invite link.

A few words used below:

- **Container**: an app packaged for Unraid's Docker tab. Skwod's server is one container.
- **Template**: a small file that fills in the container's settings for you.
- **appdata**: the folder on your array where containers keep their files
  (`/mnt/user/appdata/...`).
- **Terminal**: a window where you type commands. Unraid has one built in, and so does your
  computer (Terminal on a Mac, PowerShell on Windows).

---

## Contents

1. [What you need first](#1-what-you-need-first)
2. [Add the Skwod template](#2-add-the-skwod-template)
3. [Check the settings](#3-check-the-settings-mostly-leave-the-defaults)
4. [Press Apply](#4-press-apply)
5. [Find the one-time admin token](#5-find-the-one-time-admin-token)
6. [Open the admin page safely](#6-open-the-admin-page)
7. [Start the server and become its owner](#7-start-the-server-and-become-its-owner)
8. [Create a skwod and invite friends](#8-create-a-skwod-and-invite-friends)
9. [Voice and video calls](#9-voice-and-video-calls)
10. [Storage limits](#storage-limits)
11. [Behind your own reverse proxy](#behind-your-own-reverse-proxy)
12. [Updating](#updating)
13. [Backups](#backups)
14. [Moving to another box](#moving-to-another-box)
    - [Moving your server from a Mac to Unraid](#moving-your-server-from-a-mac-to-unraid)
15. [Troubleshooting](#troubleshooting)
16. [Check that the image is the signed one](#check-that-the-image-is-the-signed-one)
17. [Automatic updates with `latest`](#automatic-updates-with-latest)

---

## 1. What you need first

1. **Unraid 6.12 or newer, or any 7.x**, with the array started.
2. **Docker turned on.** Open **Settings → Docker** and check that **Enable Docker** says **Yes**.
   If you see a **Docker** tab at the top of the web page, it's on.
3. **SSH turned on**, so you can open the admin page safely in step 6. Open
   **Settings → Management Access** and check that **Use SSH** says **Yes**. It is on by
   default.
4. **The Skwod app on your own phone or computer.** Get it from [skwod.io](https://skwod.io).
5. About 1 GB of free space on the drive that holds appdata, and about 800 MB of free memory.
   The container is limited to 768 MB.

Your Unraid box needs normal internet access. Nothing needs to be opened on your router.

## 2. Add the Skwod template

You only download the template once. It then shows up in Unraid's own list.

1. In the Unraid web page, click the **Terminal** icon (`>_`) at the top right. A black window
   opens.
2. Copy this whole line, paste it into that window, and press **Enter**:

   ```sh
   curl -fsSL -o /boot/config/plugins/dockerMan/templates-user/my-skwod.xml https://raw.githubusercontent.com/FlayrLabs/skwod/main/deploy/unraid/skwod.xml
   ```

   It prints nothing when it works. Close the window.
3. Go to the **Docker** tab and click **Add Container** at the bottom.
4. At the top, open the **Template** drop-down and pick **skwod** (it's under *User templates*).
   The page fills in.

> **Once Skwod is in Community Applications** (the **Apps** tab), you can skip the first three
> steps: search for **skwod** in the Apps tab and click **Install**. That opens the same page.

## 3. Check the settings (mostly: leave the defaults)

The template is already set up safely. Here is what each field means. **The defaults are
right for almost everyone.**

**Main settings:**

The **Key** column is the name Unraid shows next to a field in Advanced View, and the name you
type if you [add a field by hand](#updating-from-an-older-template).

| Field | Key | Leave it as | What it is |
|---|---|---|---|
| **Name** | (Unraid) | `skwod` | The container's name. The commands in this guide assume `skwod`. |
| **Repository** | (Unraid) | `ghcr.io/flayrlabs/skwod-server:87` | Where Unraid downloads the server from: one exact **build number**, signed by Skwod's public build system. It changes only when you change it (see [Updating](#updating)). Unraid itself never checks the signature: [check it once yourself](#check-that-the-image-is-the-signed-one). If you'd rather have Unraid offer each new release, see [Automatic updates with `latest`](#automatic-updates-with-latest). |
| **Network Type** | (Unraid) | `Bridge` | Keep **Bridge**. Skwod needs no other network: see [Voice calls not working](#voice-calls-not-working-the-host-didnt-open-the-call) for what goes wrong on another container's network. |
| **Data** | path `/data` | `/mnt/user/appdata/skwod` | Where everything lives: the encrypted messages and attachments, and the keys that *are* your server's address. **Back this folder up** (see [Backups](#backups)). |
| **Connection port (UDP)** | port `47474`/udp | `47474` | The one port your friends' apps use for chat *and* calls. You don't need to forward it on your router. Forwarding it is optional and can make connections faster (see [step 9](#9-voice-and-video-calls)). |
| **Admin page access** | `SKWOD_ADMIN_ACCESS` | `local` | Who can open the admin page. **local**: only the Unraid box itself, through an SSH tunnel (step 6). **lan**: any device on your home network, with the **Admin password**; the **WebUI** button then opens it. See [step 6](#6-open-the-admin-page). |
| **Admin password** | `SKWOD_ADMIN_PASSWORD` | empty | Optional with `local`, **required** with `lan`. At least 12 characters, and not a common password: a weak one is refused, and the log says why. You sign in with it instead of the one-time token. Only a scrambled (hashed) copy is kept. Change it here and **Apply** to replace it; clear it to turn it off. |
| **Admin page port** | port `3477`/tcp | `127.0.0.1:3477` | With `local`, leave it: the admin page is published on the Unraid box itself only. With `lan`, change it to `3477` (delete the `127.0.0.1:` in front) so devices on your network can reach it. **Never forward this port on your router.** |
| **Use public relays as a fallback** | `SKWOD_PUBLIC_FALLBACK` | `true` | A drop-down, `true` or `false`. If a friend's app can't connect directly (common behind home routers), traffic goes through a public relay. It's still end-to-end encrypted; the relay only sees IP addresses and timing. Setting `false` is more private, but some friends may not be able to connect at all. |
| **Largest file (MB)** | `SKWOD_MAX_UPLOAD_MB` | `100` | The largest **single file** (photo, video, any attachment) a member may send, in megabytes, from `1` to `1900`. The apps show this number and refuse a bigger file; the server refuses it too. See [Storage limits](#storage-limits). If the owner set a limit in the Mac app's hosting settings, that one wins until it is cleared there. |
| **Attachment storage per member (MB)** | `SKWOD_BLOB_QUOTA_MB` | `5120` | How much attachment storage one member's account may use in total, in megabytes (`5120` is 5 GB). A member who reaches it has to delete messages with attachments before sending more. |
| **Free disk space to keep (MB)** | `SKWOD_BLOB_FREE_FLOOR_MB` | `1024` | The server stops storing new attachments and messages while the drive that holds **Data** has less free space than this, in megabytes (`1024` is 1 GB), so Skwod can never fill the drive. It starts again by itself once space is free. |

**Under "Show more settings"** (leave all of these alone unless you know you need the change).
An empty field means "the server's own default".

| Field | Key | Default | What it is |
|---|---|---|---|
| **Find on local network** | `SKWOD_LOCAL_DISCOVERY` | `false` | `true` announces the server on your home network so phones there connect a little faster; they connect without it too. The announcement only leaves the container with Network Type **Host** (see [Network Type Host or br0](#network-type-host-or-br0)); the admin page stays local even then. |
| **Add a device by QR** | `SKWOD_QR_PAIRING` | `false` | `true` turns on [adding a device by QR code](#optional-turn-on-adding-a-device-by-qr-code). |
| **Admin page address** | `SKWOD_ADMIN_LISTEN` | `0.0.0.0:3477` | The admin page's address *inside* the container. Who may open it is decided by **Admin page access**, not by this. |
| **Wait for Start button** | `SKWOD_WAIT_FOR_START` | `true` | The server lets nobody in until **you** press **Start server**, so nobody can claim it before you. After that, it starts by itself every time. |
| **P2P port** | `SKWOD_P2P_PORT` | `47474` | Must be the same number as **Connection port (UDP)**, on both its sides (Host Port and Container Port). If you change one, change all three. |
| **Run as (uid:gid)** | `SKWOD_RUN_AS` | `99:100` | The low-privilege user the server runs as (Unraid's usual `nobody:users`). |
| **Message storage per member (MB)** | `SKWOD_MESSAGE_QUOTA_MB` | `512` | How much message storage (encrypted text, reactions and attachment descriptions, not the attachments themselves) one member's account may use, in megabytes. `0` = no limit. One message is at most 256 KB whatever this says. |
| **Waiting sign-ups per invite** | `SKWOD_INVITE_PENDING_SIGNUPS` | `10` | How many people who signed up with the same invite may be waiting for your approval at once (minimum `1`). Approve or remove a waiting person to free a place. Invites themselves are made in the app ([step 8](#8-create-a-skwod-and-invite-friends)). |
| **Sign-in lifetime when unused (seconds)** | `SKWOD_SESSION_TTL_SECS` | `2592000` | A member's sign-in ends this many seconds after its **last use** (`2592000` is 30 days; minimum `60`). Members who open the app now and then stay signed in. |
| **Sign-in lifetime at most (seconds)** | `SKWOD_SESSION_MAX_SECS` | `31536000` | …and at the latest this many seconds after signing in, however active they are (`31536000` is 1 year; minimum `60`). |
| **Admin page: extra names** | `SKWOD_ADMIN_HOSTS` | empty | Extra names the admin page may be opened by, separated by commas (for example `tower.example.org`). IP addresses, one-word names such as `tower`, and names ending in `.local`, `.lan`, `.home`, `.home.arpa`, `.internal` or `.localdomain` always work without it. See [Troubleshooting](#troubleshooting). |
| **Admin page: addresses treated as this box** | `SKWOD_ADMIN_LOCAL_PEERS` | empty | IP addresses or ranges (CIDR), separated by commas, that the admin page treats like the Unraid box itself: they may see the owner setup link, and their password attempts are counted apart from the rest of the network. The page is plain HTTP, so name only your own computer (for example `192.168.1.20`). See [Troubleshooting](#troubleshooting). |
| **Push gateway hosts** | `SKWOD_PUSH_GATEWAYS` | empty | The host names the server may call to wake members' phones, separated by commas (for example `push.example.org`), reached over https. Empty uses the gateway built in to the image; an image built without one lets the owner's own app decide. Only for people who run their own gateway ([PUSH.md](PUSH.md)). |
| **Bots** | `SKWOD_BOTS` | empty | Empty: you turn bots on or off in the app (your skwod's **Bots** screen; off until you do). `1` forces them on for this server, `0` forces them off, and the switch in the app is then locked. Even when on, each skwod's owner decides for their own skwod. |
| **Require device-bound sign-ins** | `SKWOD_REQUIRE_BOUND_SESSIONS` | `true` | A sign-in must prove which installed app it comes from before it can do anything but link, restore or bind a device. `false` is a temporary way out for members whose apps are older than build 45 and can't update yet. |
| **Require device-signed requests** | `SKWOD_REQUIRE_DEVICE_PROOFS` | `true` | Clearing a channel, clearing, purging or deleting a skwod and changing the call server need a request signed by the member's own device. `false` accepts unsigned requests again (apps older than build 45). |
| **Connection check interval (seconds)** | `SKWOD_WS_PING_SECS` | `20` | How often the server checks that each open app connection is still there, in seconds (`1` to `120`). A connection silent for about two and a half intervals is closed, and that phone gets its notifications by push again. |
| **Delivery answer time (milliseconds)** | `SKWOD_WS_ACK_MS` | `3000` | How long an open app connection has to confirm it received a message or a call before the phone is woken by push anyway, in milliseconds (`1000` to `30000`). |
| **Sign-in recheck interval (seconds)** | `SKWOD_WS_SESSION_RECHECK_SECS` | `60` | How often the server checks that the sign-in behind each open app connection is still valid (not signed out or removed), in seconds (`1` to `600`). |
| **Advertised address (ip:port)** | `SKWOD_P2P_EXTERNAL_ADDR` | empty | Only with a fixed public IP address and **Connection port (UDP)** forwarded on your router: that address and port, for example `203.0.113.7:47474` (several separated by commas). It must be a numeric IP address and a port: anything else stops the server from starting. Empty lets the server find its own address. |
| **Connection troubleshooting log** | `SKWOD_P2P_DEBUG` | `0` | `1` writes the connection layer's detailed log, which includes the IP addresses of your members and of relays. Use it only while you look for a connection problem, set it back to `0`, and remove those lines before you share a log. |
| **Reverse proxy: public address** | `SKWOD_PUBLIC_URL` | empty | Only if you also serve Skwod through your own HTTPS reverse proxy: the public address or addresses, separated by commas (for example `chat.example.org`). See [Behind your own reverse proxy](#behind-your-own-reverse-proxy). |
| **Reverse proxy: trusted proxies** | `SKWOD_TRUSTED_PROXIES` | empty | Only with your own reverse proxy: its IP address or range (CIDR), several separated by commas, so the server believes the visitor address the proxy passes on (`X-Forwarded-For`). Nothing is trusted by default. |
| **Turn off connecting by key (P2P)** | `SKWOD_NO_P2P` | `false` | `true` stops the server from answering on **Connection port (UDP)**: nobody can reach it by its key, invite links stop working, and calls through the built-in call server stop. Only for a server reached purely through your own HTTPS reverse proxy. |
| **Turn off the built-in call server** | `SKWOD_NO_MANAGED_LIVEKIT` | `false` | `true` doesn't start the voice and video server inside the container. Calls then work only if the owner saved another call server in the app ([step 9](#9-voice-and-video-calls)). |
| **External call server UDP address** | `SKWOD_LIVEKIT_UDP_ADDR` | empty | Only when the owner saved a separate LiveKit server on your private network that sits behind a port mapping: the `ip:port` where this container reaches that server's UDP port. The built-in call server never needs it. |

**What is not a setting.** People look for these; the server has no switch for them:

- **Call ports and TURN.** The call server runs inside the container on its loopback address and
  calls travel through **Connection port (UDP)**. There is no UDP or TCP port range to open and
  no TURN server to set up ([step 9](#9-voice-and-video-calls)).
- **The API port (3000).** The template doesn't publish it: apps reach the server by its key.
  It is only for [your own reverse proxy](#behind-your-own-reverse-proxy).
- **A domain.** Not needed. **Reverse proxy: public address** is the only place one goes.
- **How long things are kept.** There is no retention setting. What the server forgets by
  itself (undelivered mail after 30 days, used-up invites after 7 days, and so on) is fixed:
  see [What the server stores, and for how long](SECURITY.md#what-the-server-stores-and-for-how-long).
- **Logging.** The log level is fixed and the log never holds members' IP addresses, except
  with **Connection troubleshooting log**. Its size is set in **Extra Parameters** (below).
- **Open sign-up.** The template has no field for it: people join with an invite you made.
- **Your own Apple or Google push keys** (`APNS_*`, `FCM_*`). The server can read them, but
  they are secrets and no published app uses that mode, so the template has no fields for them.

**Extra Parameters** (advanced view): **don't change these.** They are the safety settings:

- `--read-only`, `--cap-drop=ALL`, `--security-opt no-new-privileges:true` take away
  everything the server doesn't need.
- `--user 0:0` with only `CHOWN`, `SETUID`, `SETGID` lets the container fix the appdata folder's
  owner once at start, then switch to user `99:100` with no special rights at all before it
  talks to the network.
- `--pids-limit 256` caps the number of processes, and `--log-opt max-size=10m --log-opt max-file=3`
  keeps the log to 30 MB.
- `--memory=768m` caps its memory (the server plus its call server). This one you may raise, for
  example to `--memory=1g` for a big group. (It's here because Unraid's template has no memory
  field.)
- There is no `--restart`: Unraid's own **Autostart** switch on the Docker tab starts Skwod at
  boot, in the order and with the wait you set there (useful if another container must start
  first). Turn Autostart off and it stays off.

**Which settings to choose before Apply:** whether you want the admin page on your home network
(**Admin page access** `lan` plus an **Admin password**, and **Admin page port** `3477`), public
relays, and adding devices by QR, and how large a file your friends may send
(**Largest file (MB)**; [Storage limits](#storage-limits)). Your skwods' names and who may join are chosen later, in the app:
skwod names are end-to-end encrypted, so the server never sees them, and every invite the admin
page makes needs your approval in the app.

## 4. Press Apply

1. Click **Apply** at the bottom.
2. Unraid downloads the server (a few hundred MB, so give it a minute) and starts it. When the
   window says **Done**, close it.
3. On the **Docker** tab you'll see **skwod** with a green **started** label. After a minute or
   so the health shows as **healthy**.

## 5. Find the one-time admin token

*With an **Admin password** set you can skip this step: sign in with the password instead. With
**Admin page access** `lan` there is no token at all.*

The admin page is locked with a token that works **once**. The server writes a new one to its
log every time it starts.

1. On the **Docker** tab, click the Skwod icon and choose **Logs**.
2. Find a line like this:

   ```
   [skwod] One-time admin token: ABCDE-FGHJK-LMNPQ-RSTUV
   ```

3. Copy the token (the four groups of letters and numbers). Keep the log window open, or note the
   token down.

You'll also see `Not serving yet: open the admin page and press "Start server".` That's expected.
On builds newer than 55 the first line, `[skwod] Skwod server 0.…`, names the server's version.

If the token is used or lost, restart the container (Docker tab → icon → **Restart**). The
log then shows a new one.

## 6. Open the admin page

### With Admin page access `lan`

Click the Skwod icon on the **Docker** tab → **WebUI** (it opens `http://YOUR-UNRAID-ADDRESS:3477`),
and sign in with your **Admin password**. That's all; skip to [step 7](#7-start-the-server-and-become-its-owner).

The page is plain, unencrypted HTTP, so use `lan` only on a home network you trust: someone else on
that network who can watch its traffic could read the password or the owner setup link. **Never
forward port 3477 on your router.** Once you own the server and have invited your friends, you can
switch back to `local` (and the port back to `127.0.0.1:3477`).

### With Admin page access `local` (the default)

**Why it isn't just a web address on your network.** The admin page uses plain, unencrypted
HTTP. Until someone owns the server, the page shows the *owner setup link*, and whoever uses
that link first becomes the owner. If the page were open to your whole network, any device on your
Wi-Fi could grab it. So the page only answers on the Unraid box itself, and you reach it from
your computer through an **SSH tunnel**.

**What an SSH tunnel is:** a private, encrypted pipe from your computer to the Unraid box. While
it's open, a web address on your own computer (`http://127.0.0.1:3477`) actually shows the page
on the Unraid box.

### On a Mac, Linux, or Windows 10/11 computer on the same network as Unraid

1. Open a terminal on **your computer**: **Terminal** on a Mac, **PowerShell** on Windows (Start
   menu → type *PowerShell*).
2. Type this, replacing `tower` with your Unraid server's name or IP address (shown at the top of
   the Unraid web page, for example `tower.local` or `192.168.1.20`), then press **Enter**:

   ```sh
   ssh -L 3477:127.0.0.1:3477 root@tower
   ```

3. The first time, it asks *"Are you sure you want to continue connecting?"* Type `yes` and press
   **Enter**.
4. Type your **Unraid root password** (the one you use to log in to the Unraid web page). Nothing
   shows while you type; that's normal. Press **Enter**.
5. You're now logged in to the Unraid box in that window. **Leave the window open.** The tunnel
   works only while it is open.
6. In your web browser, open **http://127.0.0.1:3477**. (The **WebUI** button opens your Unraid
   box's address instead, which only works with `lan`.)

When you're done with the admin page, type `exit` in the terminal window, or just close it.

### If you use Tailscale

If your Unraid box and your computer are both on your Tailscale network, the same tunnel works
from **anywhere**, not just from home. Use the same command, with the box's Tailscale name (as
shown in the Tailscale app, for example `tower`) or its Tailscale IP address (it starts with
`100.`) after `root@`:

```sh
ssh -L 3477:127.0.0.1:3477 root@TAILSCALE-NAME-OF-YOUR-UNRAID-BOX
```

Then open **http://127.0.0.1:3477** as above. Don't change the template to publish the admin page
on your Tailscale or network address instead. The tunnel is what keeps the owner setup link private.

## 7. Start the server and become its owner

**On the admin page** (through the tunnel, or the WebUI button with `lan`):

1. Under **Sign in**, paste the token from step 5 (or type your admin password) and click
   **Continue**.
2. The page says *"Your server is off."* Click **Start server**.
3. After a few seconds the status shows **Running**. You'll see **Your owner setup link (not an
   invite)**: a QR code, a link that starts with `https://skwod.io/join#`, and the buttons
   **Copy invite** and **New invite**.

> **The owner setup link is not an invite for friends.** It works exactly once: the first
> person to sign up with it becomes the owner, and then it is spent. You can tell it apart by
> its code, the part after the last dot, which starts with `SKWD-` (for example
> `https://skwod.io/join#<host>.SKWD-A7X2-M9K3`). Invites for friends have an 8-character code
> with no `SKWD-`, and you make them in the app after you're the owner (step 8). If a friend
> opens the owner link, their app says *"This is the owner's one-time setup link, not an
> invite. Ask the host for an invite link."*, or that it *"has already been claimed"* once you
> have used it.

> The owner setup link is shown **only once**. If you reload the page or restart before using
> it, the page says *"Nobody has claimed this server yet, and the owner setup link is only shown
> once. Press New invite to make another."* Press **New invite**. Until someone claims the
> server, that button makes a new owner setup link.

**Open that link on your own phone or computer first, and don't send it to anyone.** The first
person to sign up with it becomes the **owner**.

### iPhone or iPad

1. Install Skwod and open it. You'll see **Sign up** / **Log in**. Leave it on **Sign up**.
2. In **Invite link from your host**, tap **Scan QR** and point the camera at the QR code on the
   admin page. Or copy the link (**Copy invite**), send it to yourself, and tap **Paste**.
   Tapping the link itself also opens the app with the link filled in.
3. The app shows **Host key …** and *"This is the owner's one-time setup link, not an invite:
   whoever signs up with it first becomes the owner of this server. Don't send it to friends."*
4. Choose a **Username** (3–32 characters: a–z, 0–9 and `_`) and a **Password** (at least 8
   characters).
5. Tap **Create account**. It shows *"Finding your host…"* for a moment, then you're in. You are
   now the owner.
6. Next comes **Save your recovery key**. Save it somewhere safe (or **Print** it), tap
   **I've saved it**, type the last 6 characters to check, then tap **Turn on recovery**.
   **Do this.** It's how you get your account back on a new phone.

### Mac

The steps are the same as on iPhone. To read the QR code from a screenshot, use **QR from image…**
instead of the camera. Pasting the link (**Copy invite** → **Paste**) is easiest. Ignore **Start
a server** at the bottom of the Mac app; that's for hosting on the Mac itself, and your server is
on Unraid.

### Android

1. Install Skwod and open it. Leave it on **Sign up**.
2. Under **Invite link from your host**, tap **Scan QR** and point the camera at the admin page,
   or tap **Paste**. It says *"This is the owner's one-time setup link, not an invite: whoever
   signs up with it first becomes the owner of this server. Don't send it to friends."*
3. Enter a **Username** and **Password**, then tap **Create account**.
4. Save your recovery key when asked, as above.

### Already using Skwod with someone else's server?

Each server is separate and has its own account. In the app, open your profile and tap **Add a
server** (Android: **Add a Skwod**). On a Mac you can also use the **Join or host a server** tile
in the left rail (Android: **Join or host a Skwod**). You get the same **Sign up** form; use your server's invite there.

### Optional: turn on adding a device by QR code

With this on, a member can sign in on a new phone or computer by scanning a QR code from a device
they're already signed in on, without typing a password. It's off unless you turn it on.

1. On the **Docker** tab, click the Skwod icon, then **Edit**.
2. Click **Show more settings** and set the **Add a device by QR** drop-down to `true`.
3. Click **Apply**. The container restarts and the server starts again by itself.

If you don't see that setting (you installed Skwod before it was added to the template), click
**Add another Path, Port, Variable, Label or Device** instead. Set **Config Type** to `Variable`,
**Name** to `Add a device by QR`, **Key** to `SKWOD_QR_PAIRING` and **Value** to `true`, then
click **Add** and **Apply**.

To use it: on a signed-in device, open **Profile → Devices → Manage… → Add a device**. On the new
device, tap **Scan from your other device**, check the server and username it names, then pick the
matching emoji on the signed-in device. Only approve a device that's in front of you, and only scan
a code from your own device: a code from someone else would add the new device to *their* account.
How it works, and what it can't protect against, is in
[SECURITY.md](SECURITY.md#adding-a-device-by-qr-build-48).

To turn it off again, set it back to `false` and **Apply**.

## 8. Create a skwod and invite friends

In the app, a **skwod** is a group with its own channels and members, and your server can host
several. Create one before you invite anyone.

**Create a skwod:**

- **iPhone:** tap your server's name with the **›** at the top, then **Create a skwod**.
- **Mac:** click **Create a skwod** in the middle of the window (or the **+** in the left rail).
- **Android:** tap **Create a server** on the empty screen (or the **+** in the rail). Android
  still calls a skwod a *server*; it moves to the new names in a later update.

Give it a **Skwod name**, keep **general** as the **First channel**, and tap **Create encrypted
skwod** (Android: **Create**).

**Invite a friend:**

1. Open the skwod's menu and choose **Invite people**. On iPhone you can also tap the person
   **+** icon next to Search.
2. Pick one:
   - **Shareable code (needs your approval)**: the safe default. The friend asks to join, and
     you let them in.
   - **One-time link (auto-join)**: whoever opens it first is in, with no approval. Send it only
     privately.
3. Send the link to your friend however you like (message, e-mail). It already says where your
   server is.
4. Your friend installs Skwod, taps or pastes the link in **Sign up**, picks a username and
   password, and taps **Create account**. With a shareable code they see *"Waiting for the host
   to let you in."*
5. You let them in: open **Invite people** → **Pending requests** (or the members list →
   **Waiting to join**) and approve them (**✓** or **Let in**). Their app sets itself up on its
   own.

Invites last 7 days, and you can **Revoke** any of them from **Active invites**. The admin
page also shows one friend invite link (needs approval) once you have created a skwod: send that
same link to everyone. Its **Reset link** button replaces it, and the old link stops working.

The admin page isn't needed day to day. Everything else happens in the app.

## 9. Voice and video calls

Calls are built in: a voice and video server (LiveKit) runs **inside** the container. It's
bound to the container's own loopback address and is never opened to your network or the
internet. Calls travel through the same encrypted connection as chat, over the one UDP port
**47474**.

- **Port forwarding is optional.** Without it, calls still work. When a direct connection can't
  be made, they go through a public relay, still end-to-end encrypted.
- **For the best call quality**, forward **UDP 47474** on your router to your Unraid box's IP
  address. Look up "port forwarding" in your router's manual. Forward **UDP only**, and **only
  47474**. **Never forward port 3477** (the admin page).
- The admin page shows **Voice and video: On** when calls are ready. It's live: if the call
  server stops, the page says **Starting…** or **Off** with the reason, and Skwod keeps trying to
  start it again by itself (after 2 seconds at first, at most a minute apart). You don't need to
  restart the container.
- **There is nothing to set up.** If somebody saved another call server for this server earlier
  (the app's *Turn on voice & video* panel did that), calls use that one and the built-in one
  stays off. The admin page then says **On, through** and its name. To go back, open the Skwod app
  as the owner → **Server settings** → **Use the built-in call server**. Only the owner can,
  from their own device.

## Storage limits

Three fields on the main form decide how much your friends can store. All are in megabytes
(1024 MB is 1 GB), and all take effect after **Apply** (the container restarts).

| You want | Change |
|---|---|
| Bigger videos or files | **Largest file (MB)**, up to `1900`. Raise **Attachment storage per member (MB)** too if one file would no longer fit in it. |
| More (or less) room per person | **Attachment storage per member (MB)**. Everybody gets the same amount. |
| More room left for your other shares | **Free disk space to keep (MB)**. Below it, nothing new is stored until space is free again. |

- A member who sends a file that is too large, or whose storage is full, is told so by the app.
- Text has its own, separate allowance: **Message storage per member (MB)** under *Show more
  settings*.
- The **Mac app** can also set the largest file (the owner's **Profile → Hosting settings**). A
  value set there is stored on the server and **wins over this field** until it's cleared there.
- Sending a file of several hundred megabytes from a phone through a public relay was **not**
  tested.

## Behind your own reverse proxy

**You don't need this.** Friends reach your server by its key, and that is the setup this guide
and the template are made for. This section is for people who already run a reverse proxy with
their own domain and HTTPS certificate (SWAG, Nginx Proxy Manager, Caddy) and want Skwod to
answer at an `https://` address **as well**. It was **not** tried on a real Unraid box.

1. The server's API listens on port **3000** inside the container, in plain HTTP. Let only your
   proxy reach it, and never publish 3000 to your network or forward it on your router.
   - A proxy that runs on the Unraid box's own network (Network Type Host): **Add another Path,
     Port, Variable, Label or Device**, Config Type `Port`, Container Port `3000`, Host Port
     `127.0.0.1:3000` (paste it; the box only lets you type digits), TCP.
   - A proxy in a container of its own (the usual SWAG or Nginx Proxy Manager setup) can't reach
     `127.0.0.1` of the Unraid box. It has to share a Docker network with Skwod and use the
     container's address there, port 3000, with no published port at all.
2. Point the proxy at it, with HTTPS and WebSocket support on.
3. Under *Show more settings*, set **Reverse proxy: public address** to the name the proxy serves
   (for example `chat.example.org`) and **Reverse proxy: trusted proxies** to the address the
   proxy's requests arrive from.
4. Leave **Turn off connecting by key (P2P)** on `false`: calls through the built-in call
   server travel over the key connection.

[SELF-HOSTING.md](SELF-HOSTING.md#5-a-vps-always-on-your-own-domain) shows a complete
reverse-proxy setup (on a VPS, with Caddy).

## Updating

**Back up first**, every time: make the encrypted backup under [Backups](#backups).

The template names one build number, so **Check for Updates** never offers a Skwod update: you
choose each one. The release notes on the
[releases page](https://github.com/FlayrLabs/skwod-releases/releases) list each build.

1. Edit the container and put the new **build number** in **Repository**, for example
   `ghcr.io/flayrlabs/skwod-server:<build number>`. The tag is the build number, not the version the apps
   show: version 0.56 is build 61, and not every number is published (builds that were never
   released are skipped). Never use the tags ending in `-amd64`, `-arm64` or `-candidate`: those
   are steps of the build.
2. Click **Apply**. Unraid downloads the new server and restarts the container. Your data in
   appdata is kept.
3. [Check the signature](#check-that-the-image-is-the-signed-one) of what was downloaded.
4. Each new version is built from the public source code, tested on both kinds of processor and
   signed before its number appears. If an update changes the database, the server
   automatically keeps a copy of the old one first, in `appdata/skwod/snapshots/` (named
   `pre-migrate-…`), and doesn't change anything if it can't make that copy.

**A published build number never changes.** If Unraid ever shows **update ready** for a numbered
tag, don't apply it: someone has replaced that image. Report it (see
[SECURITY.md](../SECURITY.md)).

**Why the backup matters:** updating is
one-way once the database has changed: an older image then refuses to start, with "was written by
a NEWER version of Skwod than this one" in the log. Your data isn't damaged. Put the newer image
back and it starts again.

**If you really must go back**, you need the encrypted backup you made **before** the update, and
the older build's number (see [Updating](#updating)). Everything since that
backup is gone, and everyone signs in again.

1. **Stop** the container and leave it stopped.
2. In the Unraid Terminal, restore the backup with the **older** image. `--replace` sets the
   current folder aside as `skwod.replaced-<time>` next to it; nothing is deleted.

   ```sh
   docker run --rm --user 0:0 --network none \
     -e SKWOD_BACKUP_PASSPHRASE='a long passphrase you wrote down' \
     -v /mnt/user/appdata:/appdata -v /mnt/user/backups/skwod:/backup \
     ghcr.io/flayrlabs/skwod-server:<older build number> \
     skwod restore --in /backup/skwod-2026-11-22.skwodbackup --data /appdata/skwod --replace
   ```

3. Edit the container, set **Repository** to the same
   `ghcr.io/flayrlabs/skwod-server:<older build number>`, and click **Apply**. That starts it.
   If the restore listed anything that came back (a removed device, a lifted ban), it's also in
   `restore-report.txt` in the data folder: remove those again.

Don't copy a file from `snapshots/` over the database yourself: that brings back devices and
sessions you removed and one-time keys that were already used, and signs out some people with no
explanation. `skwod restore` takes care of those.

After an update, everyone's apps reconnect by themselves. Nobody needs a new invite.

### Updating from an older template

Your container keeps the settings it was created with: a fixed template doesn't reach it by
itself. Two things changed in December 2026:

- **`--restart unless-stopped`** was in **Extra Parameters**. It made Docker start Skwod at boot
  even with Unraid's **Autostart** off, and ignore Autostart's order and wait. Delete it (and the
  space before it) from Extra Parameters and **Apply**; then turn **Autostart** on if you want
  Skwod started at boot.
- The admin page was in **Extra Parameters** as
  `-p 127.0.0.1:3477:3477`. That works with Network Type **Bridge**, but with any **Container**
  network (for example a tunnel container) Docker refuses it with *"conflicting options: port
  publishing and the container type network mode"*, so **Apply** and **apply update** fail.
  - **On Network Type Bridge** (the default): nothing to do. The old setting keeps working, and
    updates apply normally.
  - **On another container's network**: Docker tab → Skwod icon → **Edit**, switch the top-right
    toggle to **Advanced View**, and in **Extra Parameters** delete `-p 127.0.0.1:3477:3477` (and
    the space after it). Leave the rest exactly as it is, and click **Apply**. Better still, move
    it back to Bridge (see
    [Voice calls not working](#voice-calls-not-working-the-host-didnt-open-the-call), step 2),
    and keep the `-p` then.

The new form fields aren't in an older install's form: **Admin page access** and **Admin password**
(2 December 2026), and **Largest file (MB)**, the two other storage limits and everything else
added on 8 December 2026. Nothing is lost without them: the server uses its own defaults, the
ones in [the tables in step 3](#3-check-the-settings-mostly-leave-the-defaults). To change one,
either:

- add just that field: **Add another Path, Port, Variable, Label or Device**, Config Type
  `Variable`, **Key** from the table's Key column (for example `SKWOD_MAX_UPLOAD_MB`), **Value**
  what you want (for example `250`), then **Add** and **Apply**; or
- get the whole new form: download the template again (step 2, the `curl` line), then Docker
  tab → **Add Container** → Template **skwod**, with the same **Name** and **Data** folder as
  before. Check **Repository** and anything you had changed, then **Apply**.

Your data, address and invites stay the same either way.

## Backups

Everything your server **is** lives in `/mnt/user/appdata/skwod`: the encrypted messages, the
attachments, and `p2p.key`, the key that *is* your server's address. **If you lose this folder,
your server is gone,** and every invite and member with it.

**The simplest way:** install **Appdata Backup** from the **Apps** tab and include the `skwod`
folder. It stops the container briefly while it copies, which is the safe way to copy it.
It's a plain copy, though, for when the folder is lost. If the copy is older than an update, a
removed device or member, or a password change, putting it back undoes those, and it doesn't end
old sessions or drop used one-time keys. When you have an encrypted backup (below), restore that
one instead. If you do put a plain copy back, then before starting the container run, from the
Unraid Terminal, `docker run --rm --user 0:0 --network none -v /mnt/user/appdata:/appdata
<the image you run> skwod after-restore --data /appdata/skwod`: it signs everyone out and drops the
used one-time keys, as a restore does.

**An encrypted single-file backup (recommended as well).** Skwod can write its whole data folder
into one file locked with a passphrase, which you can safely keep off-site:

1. Stop the container. Then click its icon → **Edit**, and at the bottom click **Add another
   Path, Port, Variable, Label or Device**. Set **Config Type** to `Path`, **Container Path** to
   `/backup`, and **Host Path** to a backup share, for example `/mnt/user/backups/skwod`. Click
   **Add**, then **Apply**.
2. Open the Unraid **Terminal** (`>_`) and run this. Change the passphrase to a long one (at least
   14 characters) and **write it down**:

   ```sh
   docker exec --user 99:100 -e SKWOD_BACKUP_PASSPHRASE='a long passphrase you wrote down' skwod \
     skwod backup --data /data --out /backup/skwod-$(date +%F).skwodbackup
   ```

3. To check a backup without restoring it:

   ```sh
   docker exec --user 99:100 -e SKWOD_BACKUP_PASSPHRASE='a long passphrase you wrote down' skwod \
     skwod restore --in /backup/skwod-2026-11-22.skwodbackup --data /data --verify-only
   ```

`--user 99:100` matters: without it the command runs as the container's start-up user, which
may not look inside the data folder, and it fails with *"there is no Skwod server in /data"*. (Use your
**Run as** value if you changed it.) Without the passphrase **nobody** can open the file, you included. The **User Scripts** plugin
(Apps tab) can run step 2 every night.

The server also keeps a daily copy of its database in `appdata/skwod/snapshots/`, with the
newest seven kept. That copy is on the same disk, so it doesn't replace a real backup. On a disk
where less than 1 GB would stay free after it, no copy is made at all (the log says so).

## Moving to another box

Move the data folder and it's the **same** server on the new box: same address, same invites,
same members. Nobody has to be invited again.

**From one Unraid box to another:**

1. On the **old** box, stop the container (Docker tab → icon → **Stop**). **Keep it stopped**
   from now on. Two copies of the same server must never run at the same time.
2. With the container stopped, copy the whole `/mnt/user/appdata/skwod` folder (for example to
   a share, then to the new box). Because the container is stopped, nothing can change while
   you copy. (An encrypted backup also works, but `docker exec` needs the container running:
   ask everyone to stop posting, make the backup, then stop the container.)
3. On the **new** box, add the template ([step 2](#2-add-the-skwod-template)) but **don't
   press Apply yet**. Instead:
   - **If you copied the folder:** put it at `/mnt/user/appdata/skwod` on the new box, then
     click **Apply**.
   - **If you made an encrypted backup:** copy the `.skwodbackup` file to the new box, for
     example to `/mnt/user/backups/skwod/`, and run this in the new box's Terminal. The
     target folder must not hold a server yet (if it does, add `--replace`, which sets it aside).
     Use the same image as the template's **Repository** (here `:87`): the restored server must
     be started by the same version or a newer one:

     ```sh
     docker run --rm --user 0:0 --network none \
       -e SKWOD_BACKUP_PASSPHRASE='a long passphrase you wrote down' \
       -v /mnt/user/appdata:/appdata -v /mnt/user/backups/skwod:/backup \
       ghcr.io/flayrlabs/skwod-server:87 \
       skwod restore --in /backup/skwod-2026-11-22.skwodbackup --data /appdata/skwod
     ```

     Then click **Apply** on the template. The container fixes the folder's owner by itself at
     start.
4. Open the admin page with a new token ([steps 5](#5-find-the-one-time-admin-token) and
   [6](#6-open-the-admin-page)) and press **Start server** if it's stopped.

A restore signs everyone out once. Members just sign in again, and their apps set themselves up.
If the restore brought back people or devices you had removed since the backup, it lists them in
`restore-report.txt` in the data folder.

**From the Skwod Mac app:** see the next section.

## Moving your server from a Mac to Unraid

Started your server on a Mac and want it on an always-on Unraid box now? You can move it
**without losing anything**. Every message, member, skwod, channel and invite comes along, and
the move keeps its **address** (its key), so your friends don't need new invites.

> **The one rule: never run both at once.** Your server's address is its key, and the key moves
> with it. If the Mac and the Unraid box both run it, friends' apps reach whichever one answers
> first. Some messages then land on one copy and some on the other, and the two copies never
> merge. So the Mac's server is switched **off** before the Unraid one starts, and stays off.

**Before you start:**

- Tell your group that the server will be down for a few minutes, and that everyone will have to
  **sign in once more** afterwards with their username and password. Make sure they know their
  password. Their messages stay on their phones; nothing else changes.
- **Save your own recovery key** if you haven't yet (in the app: your profile → recovery key).
  Your phone keeps everything, but the Mac app's own entry for this server gets replaced (see
  [What your friends notice](#what-your-friends-notice)).

### On the Mac: switch the server off, then export

Stop first, then export. That way nothing can be posted after the backup is made.

1. Click the Skwod icon in the **menu bar** and choose **Stop server**. From now on, friends
   can't reach the Mac's copy.
2. Open the **Start server** window (from the app's **Start server** button) and click
   **Options**.
3. Under **Backup**, click **Export…**. Choose where to save the file (for example, the Desktop).
4. Choose a **passphrase** of at least 14 characters, type it twice, and **write it down**.
   Without it, nobody can open the file, you included. You get a file ending in
   `.skwodbackup`.
5. Make sure the Mac never starts it again by itself. **Quit Skwod** (menu bar icon → **Quit
   Skwod**). In Finder, choose **Go → Go to Folder…**, type
   `~/Library/Application Support/` and press **Enter**. Rename the folder `skwod-host-data` to
   `skwod-host-data-moved-to-unraid`. If you chose another **Storage folder** in Options, rename
   that folder instead.

   **Why:** Skwod builds up to 45 start the server again at every launch whenever that folder
   exists, even after **Stop server**. Later builds remember **Stop server**, but the rename is
   safe on every build, and the renamed folder is also an extra copy to keep for a while.

### Copy the file to Unraid

6. Copy the `.skwodbackup` file to a share on the Unraid box. In Finder, choose
   **Go → Connect to Server…**, type `smb://tower` (your Unraid box's name) and open a share. If
   you don't have a backups share, create one in Unraid's **Shares** tab, named `backups`. Put
   the file in a folder called `skwod` there, so it ends up at
   `/mnt/user/backups/skwod/` on the box.

### On Unraid: restore into an empty appdata folder, then start

7. Do [steps 1–3](#1-what-you-need-first) of this guide (add the template and look over the
   settings), but **don't press Apply yet**. If you already pressed it, stop the container and
   delete `/mnt/user/appdata/skwod` first (only if you never used that new, empty server).
8. Open the Unraid **Terminal** (`>_`) and paste this. Replace the passphrase and the file name
   with yours. The file name is case-sensitive.

   ```sh
   docker run --rm --user 0:0 --network none \
     -e SKWOD_BACKUP_PASSPHRASE='the passphrase you wrote down' \
     -v /mnt/user/appdata:/appdata -v /mnt/user/backups/skwod:/backup \
     ghcr.io/flayrlabs/skwod-server:87 \
     skwod restore --in /backup/YOUR-FILE.skwodbackup --data /appdata/skwod
   ```

   It downloads the server image the first time (a minute), then ends with a short report. It
   refuses, and changes nothing, if the passphrase is wrong or if `/mnt/user/appdata/skwod`
   already holds a server.
9. Back on the template page, click **Apply**. The container takes over the restored folder (it
   fixes the file owner by itself) and **starts serving right away**. A server that already has an
   owner doesn't wait for the Start button.
10. Check it: open the admin page ([steps 5–6](#5-find-the-one-time-admin-token)). It should say
    **Running**, with your **Members** count, **Voice and video: On** and **Reachable by invite:
    Yes**.

### What your friends notice

- The server is unreachable for the few minutes between **Stop server** on the Mac and **Apply**
  on Unraid. Then their apps reconnect by themselves, to the same address.
- **Everyone is signed out once.** A restore deliberately ends every session. Each person opens
  the app, sees the sign-in screen, and signs in with their **username and password**. Their
  chat history, skwods and channels are all still there.
- **Invites keep working.** Links you sent before the move point to the same address and still
  work (until they expire as usual).
- **You, on the Mac**: the Mac app reached its own server through a local address, which now
  has nothing behind it. Sign in to the Unraid server from the Mac like any member: open your
  profile → **Add a server**, choose **Log in**, paste the server's invite or address (from the
  Unraid admin page, or any invite), and use your owner username and password. The Mac then
  counts as a new device of your account. Keep the old entry until the new one shows your
  history (your recovery key brings it back if it doesn't). Your phones are not affected; they
  already connect by address. *(This Mac-side step has not been tested yet.)*

### The other way: Unraid back to a Mac

1. Ask everyone to stop posting for a few minutes. Make an encrypted backup on Unraid
   ([Backups](#backups), step 2), then **stop** the container right away. On the Docker tab, turn its **Autostart** switch off, so a reboot of the Unraid
   box doesn't start it again.
2. Copy the `.skwodbackup` file to the Mac.
3. In the Skwod Mac app: open **Start server → Options → Backup → Import…**, choose the file, and
   type the passphrase. Then press **Start server**.
4. Once the Mac copy works, remove the Unraid container (or leave it stopped with Autostart off,
   for a while, as a spare). As before, never run both.

## Troubleshooting

**See what the server says.** Docker tab → Skwod icon → **Logs**. Almost every problem is
explained there in plain words. Lines starting with `[skwod]` are the server's own.

**"I can't find the admin token."** It's printed when the container starts, near the top of
the log. Each token works once. Restart the container for a new one.

**The admin page doesn't load (http://127.0.0.1:3477).**
- Is the SSH window from [step 6](#6-open-the-admin-page) still open and logged in? The
  page only works while it is.
- Is the container **started**? Check the Docker tab.
- Did `ssh` say *"bind: Address already in use"*? Something on your computer already uses
  port 3477. Use another local number, for example `ssh -L 13477:127.0.0.1:3477 root@tower`,
  and open http://127.0.0.1:13477.
- Did `ssh` say *"Connection refused"*? Turn on **Use SSH** in **Settings → Management Access**.

**The WebUI button (or `http://YOUR-UNRAID-ADDRESS:3477`) doesn't load, or says *"This admin page
only answers on the machine that runs Skwod"*.** That's **Admin page access** `local` doing its
job. Either use the SSH tunnel from step 6, or set **Admin page access** to `lan`, set an **Admin
password** (12+ characters) and **Admin page port** `3477`, and **Apply**. If the log says
*"SKWOD_ADMIN_ACCESS=lan needs an admin password"* or *"SKWOD_ADMIN_PASSWORD refused"*, the
password is missing or too weak, and the page stayed local.

**The page says *"open this page by the server's address or local name"*.** You opened it by a
name that looks like an internet name (for example a DNS name of your own domain). Use the IP
address or the `tower` / `tower.local` name, or put that name in **Admin page: extra names**
under *Show more settings* (on an older install: add a variable with Key `SKWOD_ADMIN_HOSTS`).

**Signing in says *"busy, try again shortly"*, or takes a long time (with `lan`).** After many wrong
passwords from your network, Skwod checks passwords slowly, one at a time, and turns extra
attempts away. Someone (or something) on your network is guessing. To get in right away: either
put **your own computer's** IP address (for example `192.168.1.20`) in **Admin page: addresses
treated as this box** under *Show more settings* (on an older install: add a variable with Key
`SKWOD_ADMIN_LOCAL_PEERS`), which gets its own, separate allowance, and **Apply**; or switch **Admin page
access** to `local` (and the port back to `127.0.0.1:3477`), **Apply**, and use the SSH tunnel
and the new one-time token from the log (step 5). Then find the guessing device.

**The admin page says *"The owner setup link is only shown on the computer that runs the server"*.**
You opened the page some way other than the tunnel. Use the `ssh -L` command from step 6 and
**http://127.0.0.1:3477**.

**A friend's app says *"This is the owner's one-time setup link, not an invite"*.**
You sent them the owner setup link from the admin page (its code starts with `SKWD-`). It only
ever makes the owner, once. Make them an invite in the app instead (step 8) and send that.

**Friends can't connect ("Finding your host…" never ends).**
- On the admin page, **Reachable by invite** should say **Yes**. If it says **No**, check the
  log for `p2p endpoint failed to start`; usually the Unraid box has no internet yet. The
  server keeps retrying by itself.
- If it says **Yes (direct only)**, **Use public relays as a fallback** is `false`. Friends behind
  strict routers then can't connect. Set it to `true` (Edit; it's in the main settings) or forward
  UDP 47474.
- Make sure **Connection port (UDP)** (its Host Port and its Container Port) and **P2P port** are
  all the same number.
- Make sure the invite hasn't expired (7 days) or been revoked. Make a new one.

**Calls don't connect, or there's no sound or picture.** What the app says tells you where to
look:

| The app says | What it means | What to do |
|---|---|---|
| Voice is off on this server | The call server isn't running | The admin page says why next to **Voice and video**; run the check below |
| Voice is starting | It's being started, or started again | Wait a minute |
| Couldn't reach the host | The app didn't reach your server at all | Same as *Friends can't connect*, above |
| The host didn't open the call | The app reached your server, and the server said no | See [Voice calls not working](#voice-calls-not-working-the-host-didnt-open-the-call), below |
| You can't join this channel | That account may not join the voice channel | **Skwod settings** → permissions |
| Reached the call, but this device's connection blocked its sound and video | The server side works. The last step, inside the phone, fails on some connections (mobile data; a tunnel that carries everything) | Join on Wi-Fi; update the app |
| Reached the call, but sound and video didn't get through | The call server answered, the sound and picture didn't arrive | Forward **UDP 47474** ([step 9](#9-voice-and-video-calls)); run the check below |

An app older than build 51 says only *"Couldn't join the call"* for all of them.

**A safe check** for the Unraid Terminal. It prints only the sentences you see here (no addresses,
names, keys or log lines), so you can paste what it says anywhere:

```sh
c=skwod
say() { if eval "$2" >/dev/null 2>&1; then echo "$1: yes"; else echo "$1: no"; fi; }
L=$(docker logs "$c" 2>&1)
say "container running"                  '[ "$(docker inspect -f "{{.State.Running}}" "$c")" = true ]'
say "server healthy"                     'docker exec "$c" skwod healthcheck'
say "call server running now"            'docker top "$c" | grep -q "[l]ivekit-server"'
say "log: voice was turned on"           'grep -q "voice/video enabled" <<<"$L"'
say "log: voice failed at least once"    'grep -q "voice disabled" <<<"$L"'
say "log: another call server is saved"  'grep -q "another call server is saved" <<<"$L"'
say "log: no call server in the image"   'grep -q "no bundled call server" <<<"$L"'
say "memory limit was hit"               '[ "$(docker inspect -f "{{.State.OOMKilled}}" "$c")" = true ]'
unset L
```

- *call server running now: no* and *voice failed at least once: yes*: leave it a few minutes; it's
  tried again by itself. On an image older than build 51 it's tried once per start: restart the
  container.
- *call server running now: no*, *voice was turned on: no* and *voice failed: no* on an image
  older than build 51: another call server was probably saved (older images don't say so). Update
  the image, then see [step 9](#9-voice-and-video-calls).
- *memory limit was hit: yes*: raise `--memory` (below).
- Everything looks right and one person still can't join: have them try on
  Wi-Fi and on mobile data, and tell us which of the sentences above their app says.

More:
- Calls use the same connection as chat. If chat works but calls are choppy, forward **UDP
  47474** to the Unraid box ([step 9](#9-voice-and-video-calls)).
- Check that the app has permission to use the microphone and camera (phone **Settings** →
  Skwod).

### Voice calls not working ("The host didn't open the call")

The app reached your server over the encrypted connection and asked it to open the call, and the
server said no. It says no when its call server isn't running, when it can't reach it, or when
the person asking isn't signed in as a member any more.

1. **Is the call server on?** Open the admin page: **Voice and video** should say **On**. Run the
   safe check above too. If it isn't on, the reason is next to it, and the log says more.
2. **Which network is the container on?** Sharing another container's network doesn't stop
   calls by itself, but it brings the problems below, and the first one breaks everything. In the
   Unraid Terminal:

   ```sh
   docker inspect -f '{{.HostConfig.NetworkMode}}' skwod
   ```

   It should print `bridge`. If it prints `container:` and a name (often a tunnel or proxy
   container), Skwod is sharing that container's network. Chat can work
   like that, but:
   - Whenever that other container restarts or updates, Skwod is left **without any network**
     until Skwod itself is restarted, and its health still shows *healthy*. Members then see
     *"Couldn't reach the host"* or calls that fail. Restarting Skwod fixes it until next time.
   - The UDP port `47474` must be published by the **other** container, not by Skwod, and
     connections through a tunnel often can't be direct, so everything goes through public relays.
   - The admin page isn't at `http://127.0.0.1:3477` through the tunnel any more, and the
     **WebUI** link doesn't work (with `lan` access, it's on the port the other container
     publishes).
   - Older templates can't even be applied or updated there (see
     [Updating from an older template](#updating-from-an-older-template)).

   **Fix: put Skwod back on Bridge.** Skwod doesn't need another network: nothing is forwarded, friends
   reach it by its key, and messages and calls are end-to-end encrypted. (The only outside
   parties are the public relays, which see IP addresses and timing; *Use public relays* =
   `false` turns them off.) Docker tab → Skwod icon → **Edit** → **Network Type**: **Bridge**.
   If the template is older, also do the steps in
   [Updating from an older template](#updating-from-an-older-template). Check that
   **Connection port (UDP)** is `47474`, and that the admin page is published on
   `127.0.0.1:3477` (the **Admin page port**, or `-p 127.0.0.1:3477:3477` in
   Extra Parameters on an older template), then **Apply**. The data folder doesn't change: same server, same invites, same members.

   If you keep it on the other container's network anyway, restart Skwod every time that
   container restarts, and publish UDP `47474` on that container.
3. **Try again.** After a change, wait until the admin page says **Voice and video: On**, then
   start the call again. If it still says *"The host didn't open the call"*, ask that person to
   sign out of this server and back in (their session may have ended), and tell us what the safe
   check above printed.

### Network Type Host or br0

The template is made for **Bridge**. On the others Unraid doesn't publish the **Admin page port**
(it publishes ports only on Bridge), and the admin page listens on port 3477 of the network the
container is on.

- **Host:** with **Admin page access** `local` the page refuses every device except the Unraid box
  itself, so the SSH tunnel from step 6 works and nothing else on your network gets in. With `lan`,
  devices on your network reach it at `http://YOUR-UNRAID-ADDRESS:3477` with the password.
  Unraid copies each Host Port into the Container Port when you save on Host, so if you go back
  to Bridge later, Apply fails with *"invalid IP address"*. Remove **Admin page port** and add it
  again (**Add another Path, Port, Variable, Label or Device**: Config Type `Port`, Container Port
  `3477`, Host Port `127.0.0.1:3477`, TCP). The Host Port box only lets you *type* digits, so paste
  `127.0.0.1:3477` into it.
- **br0 (its own address on your network)**: `local` access is not supported there. The Unraid
  box itself can't reach the container, and the network's router isn't treated as "this
  machine", so with `local` nobody can open the admin page. Use `lan` with a password, and open
  `http://CONTAINER-ADDRESS:3477`.

**Permission errors in the log** (for example *"cannot open"*, *"Permission denied"*, or a
message about the data folder's owner, and the container stops by itself).
- Check that **Extra Parameters** still contains `--user 0:0 --cap-drop=ALL --cap-add=CHOWN
  --cap-add=SETUID --cap-add=SETGID`. The container needs those to fix the appdata folder's
  owner at start. If you removed them, put the template's original value back.
- Check that **Run as** is `99:100`.
- If you copied the folder from elsewhere, restarting the container fixes the owner by itself.
- *"could not fix data volume ownership: Permission denied"* once at every restart, and then the
  server starts normally: harmless. Current images print it whenever the folder already belongs
  to **Run as**; the next release stops printing it.

**"Out of memory", or the container keeps restarting.** It's capped at 768 MB. Make sure the box
has that much free memory. You can raise `--memory=768m` in Extra Parameters.

**Starting over (reset).** **This deletes your server for good:** every message, member and
invite. Your friends would need new invites to a new server. Only do this if you're sure, or if
you never invited anyone.
1. Stop the container.
2. In the Unraid Terminal, delete the data folder:
   `rm -rf /mnt/user/appdata/skwod`
3. Start the container, then follow this guide again from [step 5](#5-find-the-one-time-admin-token).

**Still stuck?** Open an issue at
[github.com/FlayrLabs/skwod/issues](https://github.com/FlayrLabs/skwod/issues). Include the log
lines starting with `[skwod]`, but **remove the admin token** first (and any `Join code:` line).

What the log holds about getting in: every start writes a new one-time admin token. Until someone
owns the server, a start that serves (after you pressed **Start server** once) also writes the
server's link, as `Invite:` and `App link:` lines. Once the server has an owner, builds newer than 55
write no link at all, only *"This server has an owner, so no invite link is printed here"*: invites
are made in the app, or you send the invite link shown on the admin page. **Build 55 and older** still write
`Invite:` and `App link:` lines on every start: delete those lines too before you share a log.
They don't let anyone make an account, but they are your server's address, and with **Find on
local network** on they also carry a key meant only for members.

## Check that the image is the signed one

Unraid downloads an image by its name and never checks a signature. A name (a tag) is only a
label the registry can point anywhere, so whoever could write to the image package could replace
it. Every published Skwod image is signed by Skwod's public build system with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (keyless: the signature
names the build workflow, and is recorded in a public log). Check it once after each install or
update:

1. In the Unraid **Terminal**, print the exact image (its digest) your container runs:

   ```sh
   docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/flayrlabs/skwod-server:87
   ```

   For build 87 it must print
   `ghcr.io/flayrlabs/skwod-server@sha256:5aa61be3ca7e9ea589c1dfe1b853bb42bb018b5fea5ad58f5af33600aa872856`. (The digest of the build this guide names is
   also in [`deploy/image.lock`](../deploy/image.lock); newer builds list theirs in the release
   notes.)
2. On any computer with cosign 3 or newer, check that digest's signature. With the source code:
   `deploy/verify-image.sh ghcr.io/flayrlabs/skwod-server@<digest>`. Without it:

   For build 57 and later (signed by the publish workflow on `main`):

   ```sh
   cosign verify ghcr.io/flayrlabs/skwod-server@<digest> \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --certificate-github-workflow-repository FlayrLabs/skwod \
     --certificate-identity https://github.com/FlayrLabs/skwod/.github/workflows/image-publish.yml@refs/heads/main
   ```

   For build 56 (signed before that change, by the workflow on its own tag, so the commit is
   checked too):

   ```sh
   cosign verify ghcr.io/flayrlabs/skwod-server@<digest> \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --certificate-github-workflow-repository FlayrLabs/skwod \
     --certificate-identity https://github.com/FlayrLabs/skwod/.github/workflows/image.yml@refs/tags/skwod-v56 \
     --certificate-github-workflow-sha 3c17bd862fa25eec1d4312817044cdb8847a5e5e
   ```

   It must end without an error. If it fails, stop the container and don't use that image.
3. Post-quantum check. cosign's signature rests on elliptic-curve keys. Releases from the one
   that publishes `deploy/release-pq.pub` on also sign each image digest with an ML-DSA-65 key
   (`deploy/image-signatures/<build>.json`), and `deploy/verify-image.sh` then requires that
   signature as well, with OpenSSL 3.5 or newer. Without the source code there is no
   one-line equivalent: use the script.

## Automatic updates with `latest`

If you would rather have Unraid offer each new release, set **Repository** to
`ghcr.io/flayrlabs/skwod-server:latest`. Then **Check for Updates** shows **update ready** for
each new release and **apply update** installs it. Skwod's build system moves `latest` only to a
build that passed its tests on both kinds of processor and was signed.

The trade-off: Unraid installs whatever `latest` points at, without checking the signature, at a
moment you don't choose. Anyone who could write to the image package (or who took over the
GitHub organisation) could therefore get code onto your server at your next update, and your
server holds its keys and database. With a build number, nothing changes until you change it,
and you can check each image first. That is why the template names a build number.
