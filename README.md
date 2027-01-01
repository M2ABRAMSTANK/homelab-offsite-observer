# Homelab off-site observer

An independent host checks whether the public HTTPS edge is healthy, fresh
and keeping two metrics endpoints closed. An outbound-only service sends
incidents and recoveries directly to a dedicated Telegram chat. Healthchecks
emails the owner if the observer stops checking in or cannot deliver events.
Both paths work independently of the monitored site's notification queue.

## Received an Observer.zip?

1. **Review before running.** Get the expected commit and ZIP SHA-256 from
   the monitoring owner over a trusted channel. Follow the
   [independent verification steps and reviewer checklist](docs/HOSTING.md#verify-the-zip).
   The verifier requires that hash and compares every source byte without
   executing code from the ZIP. Check the two supplied DNS names too.
2. [Prepare a dedicated unprivileged Debian 12 or 13 systemd LXC](docs/HOSTING.md#prepare-the-guest)
   with nesting off. Copy the verified ZIP to `/root/Observer.zip` inside it. Run the
   following at the private **guest** root console. Never run it on Proxmox.

   ```sh
   /usr/bin/python3 -I -S -B /root/Observer.zip setup
   ```

3. After the sandbox check, enter the three existing notification values at hidden prompts or provide
   [protected files](docs/HOSTING.md#use-existing-credentials). The installer
   starts disabled. Confirm the public checks, test notifications with the
   owner and explicitly activate the timer. Return only the `OBSERVER_OK` line.

Read [Start here](START-HERE.md) for the short operator guide and
[Hosting](docs/HOSTING.md) for the full sequence, network flows, recovery and
[how to build the private ZIP](docs/HOSTING.md#build-a-handoff-as-the-monitoring-owner).
No private queue, VPN, inbound access, automatic updates or credentials are
included in this handoff. The ZIP is a Python application, distinct from
GitHub's source download. [Validation](docs/VALIDATION.md) records what has
been tested and which checks still require the real guest and recipients.

## Manual deployment from a checkout

Create a dedicated Debian 12/13 unprivileged LXC (1 vCPU, 512 MiB RAM, 8 GiB local
storage). Keep nesting, host devices, privileged mode and host mounts disabled.
Use its Proxmox console. No inbound SSH or public ports are required.
From a reviewed checkout inside that guest, run the following as root.

```sh
apt-get update
apt-get install --no-install-recommends python3 python3-apt ansible-core ca-certificates dbus systemd
ANSIBLE_CONFIG=deploy/ansible.cfg ansible-playbook -i deploy/inventory.local.yml deploy/install.yml
```

This installs the application and hardened systemd units **disabled**. Follow the
[configuration and activation steps](docs/DEPLOYMENT.md) to provide your private
input files, check notification receipt, and start monitoring. No custom webhook
adapter needs to be built. The older generic webhook interface remains available
for existing integrations via `config.example.json`.

## Test locally without external requests

Python 3.11+ and `openssl` are sufficient. No Python runtime dependencies.

```sh
make check
make demo
```

Tests use mocks, temporary files and TLS over local socket pairs. The demo prints
`network_requests: 0` and `state_writes: 0`. Live execution needs explicit activation,
protected credentials and a non-root account. No imports install packages, enroll
Tailscale or contact providers.

| Need | Document |
|---|---|
| Host or independently review the ZIP | [Hosting](docs/HOSTING.md) |
| Manual install, optional private coverage and separate home canary | [Deployment](docs/DEPLOYMENT.md) |
| Schema, probes and native/legacy provider contracts | [Configuration](docs/CONFIGURATION.md) |
| Privileges, data flow and failure handling | [Design](docs/DESIGN.md) |
| Updates, backup, restore and removal | [Operations](docs/OPERATIONS.md) |
| Security review and operational checks | [Review](docs/REVIEW.md), [Validation](docs/VALIDATION.md) |
| Threat model and reporting | [Security](SECURITY.md) |

The private queue check stays off until a compatible authenticated endpoint and
restricted tailnet grant exist. The supplied freshness canary belongs behind the
**home** HTTPS edge, not on the observer. Neither component performs remediation.
Telegram can duplicate a message after an ambiguous send; stable event IDs make
retries identifiable. Healthchecks must use an independent email/push notification
integration so a Telegram outage cannot silence both paths.

## Source workflow

This independent repository is the `services/offsite-observer` submodule in the
parent Homelab repository. GitLab `origin` is primary and mirrors to GitHub.
Commit and push here only when authorized, verify the mirror, then separately
update the parent pointer. Never copy private inventory, tokens, chat IDs, runtime
configuration, state or production logs into public source or Git history.

No redistribution license has been selected. Public review access alone is not
a license grant; select one before offering a general reusable release.
