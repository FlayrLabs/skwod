# Skwod on Unraid: real-box test before the Community Applications listing

Skwod goes into Unraid's Community Applications (CA) only after **every step below passes on a real
Unraid box**, installed from the template exactly as a new user would. Use Unraid 7.2.3 or newer
(6.12 too, if you have one). This needs Skwod **0.54 (build 55)** or later. Check that the
container log's first `[skwod]` line says 0.54.

**How to report.** For each step write **pass** or **fail**. For a fail, add what you saw and
the log lines that start with `[skwod]`, and paste the output of the guide's *safe check*
(docs/UNRAID.md → Troubleshooting). **Remove the admin token, any invite or owner link, and any
password before you paste anything.** A pull request or an issue on this repository is fine. If an
agent does this for you, it must follow the same rule.

## Install the template

The template isn't in CA yet. Put it where Unraid looks for user templates, then add it:

```
curl -fsSL -o /boot/config/plugins/dockerMan/templates-user/my-skwod.xml \
  https://raw.githubusercontent.com/FlayrLabs/skwod/main/deploy/unraid/skwod.xml
```

Then go to **Docker → Add Container → Template: skwod**.

## The steps

1. **Fresh install, defaults.**
   - Change nothing and press Apply. Copy the generated `docker run` command shown on Apply into
     your report. In it, check that:
     - there is no `--restart`;
     - `--pids-limit 256` appears once;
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
