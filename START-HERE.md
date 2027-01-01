# Hosting the off-site observer

This ZIP runs four public HTTPS checks from a dedicated Debian container. It
sends alerts through a dedicated Telegram bot and a heartbeat to Healthchecks.
It opens no listening port and grants the monitoring owner no access to your
host or LAN. Your public egress IP is visible to those destinations.

## Before running anything

1. Get the full source commit and ZIP SHA-256 from the owner through a trusted
   channel. A hash or link printed by an untrusted ZIP cannot authenticate it.
2. Have your reviewer follow [the independent comparison](docs/HOSTING.md#verify-the-zip).
   Compare the two names in `site.json` privately with the owner. All code,
   including this guide, should match the public repository at that commit.
3. Prepare one **unprivileged Debian 12 or 13 systemd LXC** with local disk,
   synchronized host time, outbound access and a private console. Keep host mounts,
   nesting and device passthrough off. Use the [guest checklist](docs/HOSTING.md#prepare-the-guest).
   Run the installer only **inside that guest**.
4. Arrange a few minutes with the owner to confirm the test messages. Have the
   three values you already received handy. No credential belongs in this ZIP,
   a reviewer prompt, a shell command or a screenshot.

## One command in the guest

Place the verified ZIP at `/root/Observer.zip`, owned by guest root with mode
`0600`. At the private guest root console run

```sh
/usr/bin/python3 -I -S -B /root/Observer.zip setup
```

You can read the ZIP like a folder. There is no need to extract it, clone a
repository in the guest, edit YAML or run a script on the hypervisor.
If Python is missing, see [guest preparation](docs/HOSTING.md#prepare-the-guest).

**INSTALL** checks whether systemd can start a restricted process and
pass it a harmless sample credential. If this fails, keep nesting off and
stop. Enter the bot token, numeric chat ID and Healthchecks UUID or ping URL
at the hidden prompts, or use the [protected files](docs/HOSTING.md#use-existing-credentials).
Setup then installs Debian packages and the service with monitoring off.
The console can be quiet for several minutes during installation.

**CHECK** tests the approved public sites. **TEST** sends test alerts. Wait for the
owner to confirm receipt at each prompt, including a deliberate two-minute
silence plus email delivery time. Only **ACTIVATE** starts recurring monitoring.
Press Enter at a confirmation to stop. A missed heartbeat can still alert while
the timer is off.

When the command finishes, privately return only the `OBSERVER_OK` line. After
a planned reboot, give the timer a minute and run

```sh
/usr/bin/python3 -I -S -B /root/Observer.zip status
```

If a step stops, keep state intact and see [recovery](docs/HOSTING.md#recover-or-stop).
Coordinate a planned stop with the owner because it should trigger an email.
