# Validation evidence

## Unprivileged LXC rehearsal, 2027-01-01 UTC

The ZIP supports an unprivileged Debian systemd LXC with **nesting off**.
Host policy matters. In one disconnected Debian 13 lab, the stock LXC
profile blocked systemd credential mounts and guest D-Bus did not become
ready. Do not enable nesting or relax confinement to work around a failure.
The installer now uses a transient service to read a harmless credential
before taking any notification inputs or running APT.

The second lab used Debian 13, the signed Proxmox `lxc-pve` package
`7.0.0-3`, a generated AppArmor profile in enforce mode, and unprivileged
UID and GID maps with guest root mapped to 100000. The outer system was a
disconnected test machine running a Debian kernel. The container had only
loopback. This exercises real LXC and systemd without certifying a specific
Proxmox installation, template or host kernel.

The rehearsals exposed two issues that the earlier mocks missed.

- A fresh guest can return a nonzero status for a timer glob with no
  matches in [systemd 257](https://github.com/systemd/systemd/blob/v257/src/systemctl/systemctl-list-unit-files.c#L227-L237).
  Setup checks the full unit file list and still rejects a manager error,
  an empty inventory or an unexpected observer timer.
- A test of the persisted timestamp limit could cross its own boundary
  during slow writes. It now uses the same reference time for both sides
  of that comparison. Runtime limits are unchanged.

### What passed

At `cac7c0838f375d1a320fa778adadde0f346e4bdd`, all 109 offline tests passed
inside the container and on macOS with Python 3.11 through 3.15. Both
examples made zero network requests and state writes. All three Ansible
plays passed syntax checks.

The same revision produced the 37-member rehearsal ZIP using the
[example site](HOSTING.md#build-a-handoff-as-the-monitoring-owner).
All 35 source members matched their Git blobs. The remaining two
members were the commit and synthetic site. The guest ran the verified
ZIP through a private terminal with scripted replies and disposable
root-only input files. No real site, provider or recipient was involved.

- The actual guest installed packages from a signed local Debian mirror,
  ran the localhost Ansible plays and the systemd service preflight, and
  kept monitoring disabled until explicit activation.
- A local TLS simulator answered health and nonce requests, closed both
  metrics connections after TLS and simulated Telegram and Healthchecks.
  The wizard produced distinct event IDs, waited through the heartbeat
  drill and required confirmation at each step.
- Strict acceptance, a scheduled cycle and local status passed. The
  synthetic credential values were absent from the captured dialogue,
  observer journal and state. The private setup directory was gone.
- After stopping and starting the container, the guest boot ID changed.
  Its timer was active and enabled, and status returned a fresh healthy
  report. Disabling the timer then caused status to fail as intended.

### Limits of the rehearsal

One cross-architecture trial reached the ten-minute play limit before
unit installation. The timer stayed off. A separate diagnostic play
completed, and the successful fresh rehearsal used a
[virtual clock driven by guest instructions](https://www.qemu.org/docs/master/system/invocation.html)
to keep emulation overhead out of guest deadlines. The application
timeouts were unchanged. The rehearsal establishes behavior only.

The test kernel also logged denied namespace and mount attempts. The
observer ran with the profile enforced. This does not establish that
every systemd setting is effective on every host. Check the actual host,
guest and network controls. Public reachability, receipt by a human,
real delivery timing, backup and restore still require
[field acceptance](#required-field-acceptance).

## One-command handoff, 2026-12-31

Use the [hosting guide](HOSTING.md) for an independent review. The package
contains no credentials. The public tests use synthetic names, tokens and
recipient identifiers. They need no production services.

- Fresh checkouts of the public mirror at `c417925` and `8858a49` each rebuilt the same
  sample ZIP as the original checkout. A byte comparison matched and
  appending data caused the verifier to refuse it. The isolated ZIP
  application printed the same digest on Python 3.11 through 3.15 on macOS.
- All 103 offline tests passed on macOS with Python 3.11, 3.12, 3.13, 3.14
  and 3.15. One test walks the wizard through hidden entry, installation,
  the four public checks, provider drills, activation and a later status
  check. It stages real files and validates them, with simulated guest
  commands, waits, journals and provider confirmations.
- The verifier requires an independently supplied SHA-256. Even a correctly
  rebuilt ZIP with different DNS names fails against the original digest
  before the verifier parses any ZIP entries. Tests also check that providing
  a matching hash for altered source does not bypass the Git comparison.
- The suite includes duplicate JSON keys, invalid or extra site fields,
  unexpected archive members, hidden-input refusal, wrong or missing receipt
  confirmations, failed activation rollback and evidence from an earlier run.
  It also checks public DNS answer filtering, both permitted zero-byte
  post-TLS aborts and the systemd credential read ACL.
- `make demo` reported zero requests and zero state writes for both examples.
  `make syntax-check` parsed install, activation and the separate home canary
  play. The observer-only inventory has no canary host.

These checks cannot establish the operator's guest policy, current public
routes, human receipt, reboot behavior, provider outage response or restore.
Record those [field checks](#required-field-acceptance) privately.

## Earlier deployment validation, 2026-11-04

The package implements installation and activation for a dedicated unprivileged
Debian 12/13 Proxmox LXC, direct Telegram delivery, independent Healthchecks
liveness, and an optional separately installed home-edge freshness canary.
No actual offsite guest, real provider account, recipient or home endpoint was
contacted or configured during this source task.

### Reproduced evidence

| Check | Result | Scope |
|---|---|---|
| `make check` | 68 tests pass; diff whitespace check passes | Local Python, synthetic inputs and TLS socket pairs |
| Debian 12 and Debian 13 Python suites | Pass | Disposable containers, network disabled; public source mounted read-only |
| Both example configurations (`make demo`) | Zero requests, zero state writes | Native and legacy configuration validation |
| All three Ansible playbook syntax checks | Pass | Installed controller Ansible; canary group absent in observer-only example inventory is expected |
| Debian 12 and 13 installer fixtures | Eight checks pass on each | Real Ansible, Debian users and files, **simulated systemd** and fixture-only replacement of the guest-platform probe |
| Every generated observer unit | `systemd-analyze verify` passes on Debian 12 and 13 | Unit syntax/dependencies, not sandbox execution |
| Security regressions against base `a8b1fd1` | 43-test run fails with 17 assertions and 3 errors | Red proof for imported framing/state fixes; candidate passes |
| Independent security review | No remaining concrete blocker found after fixes | Read-only source review, 13 independently repeated pure checks, mocked provider failure/recovery reproduction |

The installer fixture verifies production Docker refusal before install, disabled
installation, repeat installation with **zero changed tasks** and preserved
configuration/state, active update refusal, explicit stopped update, refusal of
an activating oneshot, default-off activation refusal, and symlink refusal
without modifying its target. It also validates all generated unit files.
It deliberately does **not** emulate cgroups, credential mounts, systemd service
execution, Proxmox AppArmor, external routing or recipient delivery.

Regression coverage includes exact Telegram recipient/type checks, false/failed
API responses, fixed provider destinations, token parsing and permissions,
Healthchecks success/failure body rules, backoff staying failed, dropped-event
signaling, dead-man-path loss alerting through Telegram, failed recovery remaining
durable, state-write failure suppressing completion heartbeat, reserved dispatch
budgets, strict activation outcomes and preflight before activation. Canary
coverage checks actual HTTP handling over local socket pairs, nonce duplication,
path restrictions, no-store and schema/freshness.

The previous unpublished security changes from `0b3cc0c` were incorporated as
uncommitted source: strict response framing, complete response bodies, bounded
persisted future timestamps, short clock rollback retention and activation tests.

## Repeat locally

```sh
make check
make demo
make syntax-check
```

The following Docker commands create disposable local validation containers.
The image is a test tool, not a deployment image:

```sh
docker build -t offsite-observer-validation:12 -f tests/Dockerfile .
docker run --rm --network none -v "$PWD:/source:ro" offsite-observer-validation:12 python3 -B -m unittest discover -s tests -v
docker run --rm --network none -v "$PWD:/source:ro" offsite-observer-validation:12 python3 -B tests/installer_container.py

docker build --build-arg DEBIAN_VERSION=13 -t offsite-observer-validation:13 -f tests/Dockerfile .
docker run --rm --network none -v "$PWD:/source:ro" offsite-observer-validation:13 python3 -B -m unittest discover -s tests -v
docker run --rm --network none -v "$PWD:/source:ro" offsite-observer-validation:13 python3 -B tests/installer_container.py
```

Never run `tests/installer_container.py` in an existing operational container.
It is a disposable-filesystem harness and substitutes systemctl there.

## Required field acceptance

Use [Hosting](HOSTING.md) or [manual deployment](DEPLOYMENT.md), then retain
the following evidence privately.

- Actual unprivileged Proxmox guest, sandbox/credential mounts, clock query,
  outbound policy, local storage, resource limits and no unwanted listeners.
- Exact public readiness/freshness/negative behavior from the offsite vantage.
  The optional canary must be integrated into home Caddy through its own workflow.
- Telegram handset incident/recovery receipt and independent Healthchecks email/
  push delivery, stopped-worker timeout and recovery, provider-path outage drill.
- Optional private heartbeat endpoint, trust, read-only token and restrictive
  Tailscale grants with allowed/denied-path tests. Public-only mode needs none of
  those but makes no private-queue claim.
- Encrypted backup, protected recovery material and isolated restore.

These are installation-specific checks, not completed by source publication or
by the fixture results above. No “production accepted” claim is made.
