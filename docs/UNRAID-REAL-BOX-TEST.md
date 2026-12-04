# Skwod on Unraid: real-box test before the Community Applications listing

> **Already running Skwod on this box? Stop and read this first.** The steps below install a
> container named `skwod` from the file `my-skwod.xml` with its data in `/mnt/user/appdata/skwod`.
> On a box that already runs Skwod, the `curl` line under *Install the template* **overwrites your
> saved settings file** `my-skwod.xml` straight away, before you press anything. Apply then
> **replaces your running `skwod` container** (Unraid stops and removes a container of the same
> name, and saves the form as `my-<container name>.xml`) and **opens your real data folder**: the
> test would run against your real server, its members and its messages, and step 9's backup
> restore could overwrite them. The test's ports would also clash with yours. Either use a box (or a fresh Unraid
> trial on a spare USB stick) without Skwod, or install the test copy under its own name, file,
> data folder and ports, as in [Testing next to a real Skwod](#testing-next-to-a-real-skwod) below.
> Don't skip this: the commands later in this document assume `skwod`, so a box with both
> needs `skwod-test` in them instead.

Skwod goes into Unraid's Community Applications (CA) only after **every step below passes on a real
Unraid box**, installed from the template exactly as a new user would. Use Unraid 7.2.3 or newer
(6.12 too, if you have one). This needs Skwod **0.54 (build 55)** or later: the image tag is the
build number (`:55`), the version the apps and the server show is 0.54. Check it with
`docker exec skwod skwod --version`, which prints `skwod 0.54.0` on build 55. (Builds newer than
55 also name the version in the first line of the container log, `[skwod] Skwod server 0.…`;
build 55 doesn't.)

**How to report.** For each step write **pass** or **fail**. For a fail, add what you saw and
the log lines that start with `[skwod]`, and paste the output of the guide's *safe check*
(docs/UNRAID.md → Troubleshooting). **Remove the admin token, any invite or owner link, any
`Invite:`, `App link:` or `Join code:` line, and any password before you paste anything.** (Build
55 writes `Invite:` and `App link:` lines on every start, even once the server has an owner; newer
builds stop printing them once it has one.) A pull request or an issue on this repository is fine.
If an agent does this for you, it must follow the same rule.

## Install the template

The template isn't in CA yet. Put it where Unraid looks for user templates, then add it:

```
curl -fsSL -o /boot/config/plugins/dockerMan/templates-user/my-skwod.xml \
  https://raw.githubusercontent.com/FlayrLabs/skwod/main/deploy/unraid/skwod.xml
```

Then go to **Docker → Add Container → Template: skwod**.

### Testing next to a real Skwod

Only if this box already runs Skwod (otherwise skip to [The steps](#the-steps)). Instead of the
`curl` above, save the template under another file name and give the copy its own container name,
data folder and ports before you open it:

```
T=/boot/config/plugins/dockerMan/templates-user/my-skwod-test.xml
[ -e "$T" ] && echo "my-skwod-test.xml exists already: pick another name" || {
curl -fsSL -o "$T" https://raw.githubusercontent.com/FlayrLabs/skwod/main/deploy/unraid/skwod.xml
sed -i -e 's#<Name>skwod</Name>#<Name>skwod-test</Name>#' \
       -e 's#/mnt/user/appdata/skwod\([<"]\)#/mnt/user/appdata/skwod-test\1#g' \
       -e 's#47474#47475#g' -e 's#127\.0\.0\.1:3477#127.0.0.1:3478#g' "$T"
grep -c 'skwod-test' "$T"; }
```

The last line should print `2` (the line with the name and the line with the data folder). Then
go to **Docker → Add Container → Template: skwod-test** and, before **Apply**,
check that **Name** says `skwod-test`, **Data** says `/mnt/user/appdata/skwod-test`, **Connection
port (UDP)** and **P2P port** say `47475`, and **Admin page port** says `127.0.0.1:3478`. If any
of them still shows the real value, fix it in the form: Apply with the name `skwod` would replace
your real container's saved settings.

While you test, read every command in this document with those values: `skwod-test` for the
container name (`docker logs skwod-test`, `docker exec skwod-test …`), `/mnt/user/appdata/skwod-test`
for appdata, `47475` for the UDP port, and `3478` for the admin page
(`ssh -L 3478:127.0.0.1:3478 root@TOWER`, then http://127.0.0.1:3478; in step 4 set Admin page
port to `3478`). Step 9's upgrade check needs an older install: run it only on a test copy you
made with the older template, never on your real container. When you're done, remove the
`skwod-test` container, its template (`my-skwod-test.xml`) and `/mnt/user/appdata/skwod-test`.

## The steps

1. **Fresh install, defaults.**
   - Change nothing and press Apply. Copy the generated command shown on Apply (for a new
     container it starts `docker run -d`) into your report. In it, check that:
     - there is no `--restart`;
     - `--pids-limit 256` appears exactly once, near the end with the other Extra Parameters, and
       there is no other `--pids-limit` (such as Unraid's default `--pids-limit 2048` near the
       start). Unraid 7.2.3 adds its own limit only when Extra Parameters has none in the form
       `--pids-limit <number>`. To count rather than read: paste the command into a file and run
       `grep -o -- '--pids-limit [0-9]*' FILE`, which should print one line,
       `--pids-limit 256`. Afterwards `docker inspect -f '{{.HostConfig.PidsLimit}}' skwod` should
       print `256`;
     - `--log-opt max-size=10m --log-opt max-file=3` is there;
     - `-p '127.0.0.1:3477:3477/tcp'` and `-p '47474:47474/udp'` are there.
   - Within two minutes the container shows *healthy*.
   - The log has no "Permission denied" or "could not fix data volume ownership" line.
2. **Local admin access holds.**
   - From another device on your network, `http://TOWER:3477` does **not** answer.
   - Through `ssh -L 3477:127.0.0.1:3477 root@TOWER`, http://127.0.0.1:3477 opens.
   - The one-time token from the log signs in, **Start server** works, and the owner setup link is
     shown.
3. **Owner and a call.**
   - The owner link opened on a phone makes that phone the owner.
   - A second person joins with an invite.
   - A **voice call** between them connects. The log has no "didn't open the call".
   - Then try a video call.
4. **LAN access from the form.**
   - Edit the container: set Admin page access to `lan`, an Admin password of 12+ characters,
     and Admin page port `3477`. Press Apply.
   - The WebUI button opens the page from another device, the password signs in, and no token is
     printed.
   - The password appears only in `docker inspect -f '{{json .Config.Env}}' skwod`. It is not in
     the log, and not in `ps` inside the container.
   - `/mnt/user/appdata/skwod/admin-password` holds a hash, not the password, with mode `0600`.
5. **Refusals are clear.**
   - Set `lan` with an empty password, then with a password shorter than 12 characters. Each time
     the page stays local and the log says why in one line, without the password.
   - Change the password and Apply: the old one stops working and the new one works.
6. **Autostart owns starting.**
   - With Autostart off, reboot: Skwod stays stopped.
   - With Autostart on, ordered after another container with a 10 s wait, reboot: Skwod starts
     after it.
7. **Updates.**
   - With `:latest`, *Check for Updates* shows up to date.
   - After a newer build is published it shows an update. Applying it keeps the data. A database
     change leaves `snapshots/pre-migrate-…` in appdata.
   - With a pinned tag such as `:55` in Repository, everything works the same and no update is ever
     offered.
8. **Other network types.**
   - Network Type **Container**, using another container's network: Apply succeeds, with no
     "conflicting options" error.
   - Network Type **Host**, with access `local`: a device on your network is refused with the
     "only answers on the machine that runs Skwod" message, and the SSH tunnel still works.
9. **Upgrading from the older template, and backups.**
   - On an install from the pre-December template (with `--restart unless-stopped` and `-p` in
     Extra Parameters), follow docs/UNRAID.md → "Updating from an older template". It ends up
     behaving like the new template.
   - The backup and restore commands in the guide work as written.
10. **Edit and Apply.** Change one setting, for example *Add a device by QR*, and press Apply. The
    container is re-created and the setting takes effect, keeping the data and the owner.
11. **Previous Apps.** Remove the container and reinstall it from **Apps → Previous Apps**. The
    settings come back, and the same skwod (same address, same members) comes up.
12. **Quiet log.** A plain restart shows no error-looking lines in the container log.

## When every step passes

Say so on the repository, with your Unraid version(s). The owner then posts the **[Support] Skwod**
thread on the Unraid forums and submits the template to Community Applications.
