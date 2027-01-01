# Review and run the one-command ZIP

The hosting operator supplies one disposable, unprivileged Debian LXC. The
monitoring owner supplies the approved public names, the dedicated notification
credentials and a person who can confirm alerts. The two operators should be
available together for the first run. See [the short version](../START-HERE.md).

## Verify the ZIP

Treat the ZIP as executable code. Do this as an ordinary user on a review machine
with Git and Python 3.11 or newer. Authenticate the expected **40-character
commit** and **64-character SHA-256** with the sender independently. Keep the ZIP
outside the checkout. At the prompt, paste the authenticated full commit ID.

```sh
git clone --no-checkout https://github.com/M2ABRAMSTANK/homelab-offsite-observer.git observer-review
cd observer-review
printf 'Expected full commit > '
read -r revision
git checkout --detach "$revision"
git rev-parse HEAD
```

Stop if any command failed or the displayed commit differs. Inspect the
checkout first. The following command runs the verifier from the
reviewed checkout. It neither imports nor extracts the ZIP. Run it from that
checkout, with the ZIP one directory above it. At this second prompt, paste
the SHA-256 authenticated with the owner. Never take it from the received ZIP.

```sh
printf 'Expected ZIP SHA-256 > '
read -r digest
python3 -I -S -B tools/pack.py verify --sha256 "$digest" ../Observer.zip
```

Require exit 0, `MATCH`, the expected commit, the expected SHA-256 and the
exact two authorized hostnames. Stop on any difference, even if the package's
own inspection looks sensible. The verifier checks the required SHA-256 before
parsing the ZIP. It rebuilds the uncompressed archive byte for byte,
compares every bundled source file to its Git blob and
rejects extra members, duplicates, path changes, appended data, changed modes
and altered source. It **cannot decide who owns the supplied DNS names**. A
validly rebuilt package with different names fails the original hash check.
Anyone who can replace both the file and the expected hash can change the
destinations. Use a trusted channel. A ZIP on its own is unsigned.

The only sender-specific input is `site.json`, two distinct lowercase sibling
DNS names. `SOURCE.txt` records the commit. The [allowlist, profile and archive
format](../tools/bundle.py) define every other byte. Site data cannot select
code, a package mirror, an Ansible target, a port, a credential path or a shell
command. The ZIP excludes inventory from the home site, test harnesses,
credentials, state and Git history. Keep it private because it identifies the
monitored endpoints.

### Review map

| Inspect | Question to answer |
|---|---|
| [Entry point](../__main__.py) and [builder](../tools/pack.py) | Does the archive match the reviewed sources? Does the default action stay offline? |
| [Guest checks](../tools/guest_check.py) and [setup](../tools/setup.py) | What runs as root? Which paths can change? How are confirmation and recovery handled? |
| [Local inventory](../deploy/inventory.local.yml), [install](../deploy/install.yml) and [activation](../deploy/activate.yml) | Does the play affect only this LXC? Is installation initially disabled? |
| [Unit](../systemd/offsite-observer.service) and [timer](../systemd/offsite-observer.timer) | What can the runtime access? What restarts at boot? |
| [Transport](../observer/transport.py), [checks](../observer/checks.py) and [runner](../observer/runner.py) | Which public HTTPS requests are sent? Are redirects, split DNS and stale replies refused? |
| [Providers](../observer/providers.py), [provider tests](../observer/provider_test.py) and [state](../observer/state.py) | Which data leaves the guest? How are retries and dropped messages handled? |

You can give these instructions to a reviewing agent.

> Work from a clean checkout at the authenticated commit. Do not execute
> untrusted ZIP code, contact endpoints, request secrets or change the host.
> Compare the archive with the reviewed builder. Audit root commands, local
> inventory, credential handling, destinations, sandbox, state, timer activation
> and failure recovery. Run the offline tests. List discrepancies and anything
> still requiring guest or recipient evidence. Let the operator decide whether
> to install.

Run `make check` and `make demo` in the checkout with Python and OpenSSL.
`make syntax-check` additionally needs Ansible. The examples stay disabled.
[Validation](VALIDATION.md) separates local test results from field acceptance.

## Prepare the guest

- Choose a fresh **unprivileged** Proxmox LXC using Debian 12 or 13, systemd,
  a synchronized host clock, 1 vCPU, 512 MiB RAM or more and 8 GiB local disk.
  Keep nesting, privileged mode, host bind mounts, device passthrough and TUN
  off. Verify these in Proxmox. Guest checks cover the OS, systemd, LXC,
  user/group mappings and protected paths. The installer rejects visible
  [LXC nesting helper mounts](https://manpages.debian.org/trixie/lxc/lxc.container.conf.5.en.html#APPARMOR_PROFILE).
  Their absence cannot prove the entire host policy.
- Confirm the console, systemd, D-Bus and guest clock work on that host.
  The host kernel, container manager and security profile all affect systemd
  isolation. A Debian version alone cannot establish compatibility. Keep
  nesting off even when troubleshooting.
- Use the console. Keep inbound access blocked except established replies.
  Disable unwanted template listeners according to your own policy. This ZIP
  does not configure a firewall, add SSH access, enroll Tailscale, provision
  a guest, change DNS or modify the Proxmox host.
- Start with a patched guest. Setup uses the guest's approved package sources,
  refreshes the APT index and installs missing prerequisites and dependencies.
  It asks APT to refuse removals and [skip upgrades of already installed
  packages named on the command line](https://manpages.debian.org/trixie/apt/apt-get.8.en.html).
  Keep OS security updates under your normal maintenance policy.
- Allow normal guest DNS and trusted Debian package repositories. Allow outbound
  HTTPS on TCP 443 to the two reviewed public names, `api.telegram.org` and
  `hc-ping.com`. Use an independent resolver with a public view and no home
  VPN route. The application checks resolved addresses. Enforce actual egress
  policy on the host or network. See [security limits](../SECURITY.md).
- Transfer the verified file through your usual private guest file transfer.
  As guest root save it at `/root/Observer.zip`, owned by root, mode `0600`.
  Recheck `sha256sum /root/Observer.zip` against the trusted digest after copying.
  The guest needs Python 3.11+. If missing, install it in the guest with
  `apt-get update && apt-get install --no-install-recommends python3`.

## Use existing credentials

The default is a private interactive prompt for each value. Echo must be off.
Never put values in command arguments, environment variables, shell history,
Git, issues, chat with a reviewer, or pasted logs. Use a private, unrecorded
console. The bot must be dedicated to this observer and the owner must have
started its chat. A person with the bot token can act as the bot.

Alternatively, use a root-owned directory `/root/offsite-private` with mode
`0700` and the following root-owned regular files, each mode `0600`. Each
contains just one value. Links and group/world-readable files are refused.
An existing directory selects this mode and incomplete input stops setup.

| File | Single value |
|---|---|
| `provider.token` | Dedicated Telegram bot token |
| `telegram_chat.token` | Exact signed numeric Telegram chat ID |
| `heartbeat.token` | One Healthchecks check UUID, without a URL or suffix |

The hidden Healthchecks prompt also accepts the complete `https://hc-ping.com/<UUID>`
success URL. Use the single-check ping secret. No management API key is needed.
Keep file inputs separately protected or retire them through your secure
credential policy after installation. Setup leaves originals alone.

The owner should confirm a dedicated, unpaused [simple Healthchecks schedule](https://healthchecks.io/docs/configuring_checks/)
with **60 s period, 60 s grace**, POST-only, no content filtering and an
independent email integration with DOWN and UP notifications. No other
machine should ping this check. A clone can hide a failure.

## Run setup

From the guest's private root console run

```sh
/usr/bin/python3 -I -S -B /root/Observer.zip setup
```

The file is a [Python ZIP application](https://docs.python.org/3/library/zipapp.html).
No extraction step or downloaded bootstrap script is needed. Running the
verified ZIP without an action prints the destinations and hash offline.
Running any ZIP, including its inspection action, executes its entry point.

The owner's one-line command may first feed the independently authenticated
digest and the exact path `/root/Observer.zip` to `/usr/bin/sha256sum --check -`.
Check that it uses `&&` to start the same Python command above only on a
match. Review any command before pasting it. No credential belongs in it.

During package installation and the local Ansible plays the console can
stay quiet for several minutes. Setup suppresses raw command output to
protect local details. Let it finish. If it stops, use the
[recovery guide](#recover-or-stop) before retrying.

| Prompt | What happens if you consent |
|---|---|
| `INSTALL` | Test guest isolation with a public sample. Then validate credentials, refresh the package index and install Debian's Ansible, Python APT bindings, CA certificates, D-Bus and systemd prerequisites. Run the local install play and network-free sandbox, clock, state and credential preflight. |
| `CHECK` | From the service sandbox, test readiness, a fresh nonce and two expected denials. A failed or ambiguous result stops here. |
| `TEST` | Send a Telegram test incident and recovery, [spaced for one chat](https://core.telegram.org/bots/faq#my-bot-is-hitting-limits-how-do-i-avoid-this). Confirm matching event IDs with the owner. Then ping Healthchecks and wait at least 120 seconds without pinging. |
| Receipt prompts | Wait for a new missed-heartbeat email, then recovery. Test an explicit failure ping and its recovery separately. Confirm each with the owner. The installer spaces pings to respect [provider limits](https://healthchecks.io/docs/http_api/). |
| `ACTIVATE` | Enable the two configuration flags, run preflight and a strict live acceptance cycle, then enable the timer and wait for a healthy scheduled result. |

Acknowledge only genuine receipts. Enter at a confirmation exits without
continuing. An installation can remain disabled indefinitely. Provider tests
are real messages and can leave the external check down while monitoring is off.
A response from the API alone cannot prove that a person received anything.

### Optional checks while paused at CHECK

Before authorizing the HTTPS probes, the operator can inspect the disabled
installation from a second private console in the guest. These commands
read local unit settings without starting the observer.

```sh
systemctl show offsite-observer.timer -p ActiveState -p UnitFileState
systemctl show offsite-observer.service -p User -p Group -p NoNewPrivileges -p ProtectSystem
```

Expect an inactive, disabled timer, user and group `offsite-observer`,
`NoNewPrivileges=yes` and `ProtectSystem=strict`. Keep results private.
Stop on any mismatch. These settings describe what systemd requested.
Review host confinement, actual network rules and any local overrides
separately. A successful credential check cannot certify every restriction.

### What changes and what leaves

Before reading new or existing credentials or running APT, setup uses
[`systemd-run`](https://manpages.debian.org/trixie/systemd/systemd-run.1.en.html)
to start one transient service as UID and GID 65534. It uses the observer's
isolation settings to read a systemd credential containing only the public
`/etc/debian_version` string. It must confirm the copy matches. The probe
makes no requests, creates no observer state and installs no unit. The
manager can retain local journal entries. The later installed preflight
still has to pass under the actual service account.

The installer runs as guest root, uses Debian packages and a fixed localhost
Ansible inventory, creates the non-login `offsite-observer` user and group,
installs reviewed Python files beneath `/opt/offsite-observer` and writes
`offsite-observer*` units and credential drop-ins under `/etc/systemd/system`.
Protected configuration, the three tokens and the handoff SHA-256 are under
`/etc/offsite-observer`. Setup uses a private temporary staging directory under
`/run` and a setup lock there. The installed service runs without root, with
[systemd credentials](https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html)
and local state at `/var/lib/offsite-observer`. Root and infrastructure
administrators who control the guest can read its secrets.

Every 30 seconds, the observer makes the following checks. TLS and certificate
hostname verification are required. The public profile refuses local, mixed
public/private and special-use DNS answers before connecting. It never follows
redirects. No credential accompanies a request to the monitored edge.

| Destination | Request and evidence |
|---|---|
| Gateway | `GET /health` must return HTTP 200 with exactly `{"status":"ok","apns_connectivity":"ok"}`. |
| Gateway | `GET /v1/observer/canary` sends a random nonce. The response must echo it with a current UTC time and `Cache-Control: no-store`. |
| Gateway and companion | After both positive checks pass, `GET /metrics` must close or reset after verified TLS with zero HTTP bytes. Even an HTTP denial is unexpected for this profile. The companion health route is intentionally public. |
| Telegram | Test or event POSTs send the dedicated token in the URL, the chat ID, observer label, event kind, UTC time and event ID. No bot polling or remote commands. |
| Healthchecks | Empty POSTs use a secret UUID in the path. A completed cycle pings success when notification delivery is clear. Pending or dropped events use `/fail`. |

The observer stores reduced verdicts, timestamps and retry state. It does not
forward home response bodies. Each destination sees the egress address. The
DNS resolver sees queried names. Do not enable URL logging or TLS interception.
[The contracts](CONFIGURATION.md) and [operations guide](OPERATIONS.md)
describe failure thresholds, retries and limits. This profile has no private
queue, VPN, host management, automatic repair or software update path.

## Verify operation

Return only the `OBSERVER_OK` line privately. This reports the source revision,
check time, timer, last healthy cycle, accepted heartbeat and queue counters.
It does not attest to recipient identity, backup or future delivery. Allow
a minute after a scheduled restart or reboot, then run

```sh
/usr/bin/python3 -I -S -B /root/Observer.zip status
```

Status checks the local marker, installed Python sources, base service and
timer files, active config, timer state and a recent completed service result
from the current boot. It does not audit every systemd override or contact a
provider. Record the actual offsite
vantage, UTC times, matching event IDs, observed email timing and reboot result
privately. Coordinate a real stopped-observer and recovery drill, test notification
path loss with isolated test credentials, and verify encrypted backup and
network-disconnected restore using [Operations](OPERATIONS.md). The setup
dialogue cannot prove these field checks.

## Recover or stop

Keep the previous state, even on failure. Never grant privileges or weaken the
sandbox to get past a check. Agree on a monitoring window before stopping a
working installation. To stop recurring execution inside the guest run

```sh
systemctl disable --now offsite-observer.timer
systemctl stop 'offsite-observer*.service'
systemctl is-enabled offsite-observer.timer
systemctl is-active offsite-observer.timer
```

Expect `disabled` and `inactive` with nonzero status from the last two checks.
Stopping can produce a missing-heartbeat email. A failed activation attempts
to stop the timer and workers and restore both flags to false. Verify this
manually after interruption, power loss or any recovery warning.

| Where it stopped | What to check privately |
|---|---|
| Before install | Verify guest identity, mapping, file permissions, private console and the three correct inputs. Check APT sources and free space. |
| Temporary sandbox check | Inspect `journalctl -b -u offsite-observer-sandbox-check.service` locally. Confirm a supported, patched host and guest can create systemd credentials and restricted service namespaces with nesting off. Leave the guest disabled if this fails. |
| Install or preflight | Check guest capacity, clock, D-Bus, credential access and the unit sandbox. If present, inspect `systemctl status offsite-observer-preflight.service`. A timeout can leave files or packages behind. For a partial install without `/etc/offsite-observer/handoff.sha256`, preserve evidence and restore the clean guest or follow the manual guide. Never create the marker yourself. |
| Public check | Inspect `journalctl -b -u offsite-observer-public-test.service -n 12` locally. Check public DNS, certificates, nonce freshness, clock and edge access rules with the owner. |
| Delivery | Check the specific provider test unit, bot/chat permissions, dedicated check, timing and email filtering. Do not mark delivery verified on API success alone. |
| Activation or status | Check both `offsite-observer-acceptance.service` and `offsite-observer.service`, pending/drop counts and trusted time. Preserve failed state. Do not delete messages or reset counters to force a pass. |

Rerun setup with the identical ZIP after a clean disabled installation.
Choose `REUSE` to keep its credentials. To correct an input, update the three
protected source files first if using file input, then choose `REPLACE`.
Without a source directory, replacement asks for all three values again with
echo off. Both paths repeat the checks. Setup refuses an active timer, changed
handoff, enabled configuration or unknown existing installation.
For changes to an active installation, rollback, uninstall and revocation
see [manual deployment](DEPLOYMENT.md) and [operations](OPERATIONS.md).
Do not send full journal or Ansible output to the owner or publish it.

## Build a handoff as the monitoring owner

Use an independently reviewed clean Git checkout. Outside the repository,
create a private directory with mode `0700` and a `site.json` file containing
only the two real public names. This illustrative shape is for review only.

```json
{"gateway":"edge.example.org","companion":"companion.example.org"}
```

From the checkout run the following with your own private paths. The builder
creates a new mode-`0600` file and refuses to overwrite an existing one.
At the verification prompt enter the digest printed by the trusted builder.

```sh
python3 -I -S -B tools/pack.py build --site ../private/site.json ../private/Observer.zip
printf 'Builder ZIP SHA-256 > '
read -r digest
python3 -I -S -B tools/pack.py verify --sha256 "$digest" ../private/Observer.zip
```

Share only the ZIP privately with the designated operator. Authenticate the
commit and hash separately. Never publish a populated profile or use this
package as a way to transfer tokens. For a different readiness contract,
network topology or provider use the [manual workflow](DEPLOYMENT.md).
