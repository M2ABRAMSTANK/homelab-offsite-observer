"""Interactive, guest-local installation. No remote inventory or arbitrary extra vars."""
from contextlib import contextmanager
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory, NamedTemporaryFile
import time
import warnings

from observer import config, providers
from observer.acceptance import accepted
from observer.checks import json_object, utc
from tools import bundle, deployment_check, guest_check

ETC = Path('/etc/offsite-observer')
APP = Path('/opt/offsite-observer')
STATE = Path('/var/lib/offsite-observer')
UNITS = Path('/etc/systemd/system')
PRIVATE = Path('/root/offsite-private')
TIMER = 'offsite-observer.timer'
WORKER = 'offsite-observer.service'
ACCEPTANCE = 'offsite-observer-acceptance.service'
TOKENS = {
    'provider_token': ('provider.token', 'Dedicated Telegram bot token'),
    'telegram_chat': ('telegram_chat.token', 'Numeric Telegram chat ID'),
    'heartbeat_token': ('heartbeat.token', 'Healthchecks check UUID or hc-ping.com URL'),
}
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LC_ALL': 'C.UTF-8',
       'DEBIAN_FRONTEND': 'noninteractive', 'SYSTEMD_PAGER': 'cat', 'PYTHONDONTWRITEBYTECODE': '1'}


class Stop(Exception):
    """Only fixed, credential-free operator guidance belongs here."""


def require(condition, message):
    if not condition:
        raise Stop(message)


def confirm(word, question):
    print(question, flush=True)
    require(input(f'Type {word} to continue, or press Enter to stop > ').strip() == word,
            'Confirmation declined. No further steps will run.')


def command(argv, message, *, cwd='/', env=ENV, timeout=40, output=False):
    # Never use a shell, trace arguments, or forward tool output containing
    # potentially sensitive paths, responses, controller facts or credentials.
    with subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if output else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            data, _ = proc.communicate(timeout=timeout)
        except BaseException as error:
            # An interrupted play must not leave a child enabling the timer
            # after the parent has already attempted to roll activation back.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if isinstance(error, subprocess.TimeoutExpired):
                # TimeoutExpired can contain the entire command and its output.
                raise Stop(f'Timed out after {timeout} seconds. {message}') from None
            raise
        require(proc.returncode == 0, message)
    if output:
        return data.decode('utf-8')


def systemctl(*args, output=False):
    return command(['/usr/bin/systemctl', *args], 'systemd could not complete a required operation. '
                   'Check the relevant unit locally and preserve state.', output=output)


def sandbox_check(files):
    """Test the guest's systemd isolation before handling any operator secrets."""
    keys = {
        'NoNewPrivileges', 'CapabilityBoundingSet', 'AmbientCapabilities', 'ProtectSystem',
        'ProtectHome', 'PrivateTmp', 'PrivateDevices', 'ProtectKernelTunables',
        'ProtectKernelModules', 'ProtectControlGroups', 'ProtectKernelLogs', 'ProtectClock',
        'RestrictSUIDSGID', 'RestrictRealtime', 'LockPersonality', 'MemoryDenyWriteExecute',
        'RestrictAddressFamilies', 'SocketBindDeny', 'SystemCallFilter',
    }
    # Only the reviewed service's isolation settings. No ExecStart, path
    # overrides, provider credentials, network probes or persistent units.
    lines = files['systemd/' + WORKER].decode('ascii').splitlines()
    settings = [line for line in lines if line.partition('=')[0] in keys]
    require(len(settings) == len(keys) and {s.partition('=')[0] for s in settings} == keys,
            'Unexpected service isolation settings. Review the source.')
    # This is a fixed program, passed directly to isolated Python. Both
    # copies of the Debian release string contain public information.
    program = (
        "import os, pathlib\n"
        "p = pathlib.Path(os.environ['CREDENTIALS_DIRECTORY']) / 'sample'\n"
        "if os.geteuid() == 65534 and p.read_bytes() == pathlib.Path('/etc/debian_version').read_bytes():\n"
        "    print('credential-readable')\n"
    )
    problem = ('Guest systemd sandbox or credential check failed. Check host compatibility '
               'and guest services. Keep nesting off and preserve the security profile. '
               'No notification inputs were read or packages installed.')
    print('Checking the guest sandbox with a temporary non-secret credential.', flush=True)
    try:
        result = command([
            '/usr/bin/systemd-run', '--quiet', '--wait', '--pipe', '--collect',
            '--unit=offsite-observer-sandbox-check.service', '--uid=65534', '--gid=65534',
            '--property=RuntimeMaxSec=15s', '--property=TimeoutStartSec=15s',
            '--property=TimeoutStopSec=5s', '--property=LoadCredential=sample:/etc/debian_version',
            *('--property=' + setting for setting in settings),
            '/usr/bin/python3', '-I', '-S', '-B', '-c', program,
        ], problem, timeout=40, output=True)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise Stop(problem) from None
    require(result == 'credential-readable\n', problem)


def ensure_quiet():
    active = systemctl('list-units', '--state=active,activating,deactivating,reloading',
                       '--no-legend', '--plain', 'offsite-observer*.service', TIMER, output=True)
    require(not active.strip(), 'Observer already running. Use status. Setup will not stop an existing installation.')
    # systemd 257 returns an error for a glob with no matching unit files.
    # Query the full inventory so absence on first install is unambiguous.
    listing = systemctl('list-unit-files', '--no-legend', '--plain', '--full', output=True)
    require(listing.strip(), 'No unit files returned. Check the guest systemd installation.')
    timers = []
    for row in listing.splitlines():
        fields = row.split()
        if fields and fields[0].startswith('offsite-observer') and fields[0].endswith('.timer'):
            timers.append(fields[:2])
    require(not timers or timers == [[TIMER, 'disabled']],
            'Unexpected observer timer or timer not disabled. Review it before continuing.')


def timer_state(running):
    values = systemctl('show', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'UnitFileState',
                       TIMER, output=True)
    expected = {'LoadState=loaded', 'ActiveState=active' if running else 'ActiveState=inactive',
                'UnitFileState=enabled' if running else 'UnitFileState=disabled'}
    require(set(values.splitlines()) == expected, 'Unexpected timer state. Inspect offsite-observer.timer locally.')


def fresh_report(unit, since):
    """Never forward unfiltered journal data. Ignore older runs and manager messages."""
    raw = command(['/usr/bin/journalctl', '-b', '--no-pager', '-n', '12', '-o', 'json',
                   '--output-fields=MESSAGE,_SYSTEMD_UNIT', '-u', unit],
                  'Could not read local systemd evidence.', output=True, timeout=10)
    for line in reversed(raw.splitlines()):
        entry = json_object(line)
        if entry.get('_SYSTEMD_UNIT') != unit or int(entry['__MONOTONIC_TIMESTAMP']) < since:
            continue
        try:
            report = json_object(entry['MESSAGE'])
        except (KeyError, TypeError, ValueError):
            raise Stop('Unusable journal result. Review the service locally.') from None
        require(type(report) is dict, 'Unexpected journal result. Review the service locally.')
        return report
    return None


def start_test(unit):
    stamp = time.monotonic_ns() // 1000
    print('Running', unit, flush=True)
    systemctl('start', unit)
    command(['/usr/bin/journalctl', '--sync'], 'Unable to synchronize the guest journal.')
    result = fresh_report(unit, stamp)
    require(result is not None, 'No fresh result in the journal. Check the unit and journald locally.')
    return result


def provider_test(action):
    report = start_test(f'offsite-observer-provider-test@{action}.service')
    require(report.get('action') == action and report.get('transport_accepted') is True,
            'Provider did not acknowledge the requested test.')
    if action in ('incident', 'recovery'):
        event = report.get('event_id')
        require(type(event) is str and re.fullmatch('[a-f0-9]{32}', event), 'Missing Telegram test ID.')
        print('Telegram', action, 'event', event)
        return event


def wait_until(deadline, reason):
    delay = deadline - time.monotonic()
    if delay > 0:
        print(f'{reason} Waiting {int(delay) + 1} seconds.', flush=True)
        time.sleep(delay)


def drill():
    """Provider acknowledgment alone cannot certify recipient delivery."""
    confirm('TEST', 'With the monitoring owner ready, send two Telegram tests and exercise '
            'Healthchecks email on a dedicated 60 s period / 60 s grace check. Allow several minutes.')
    incident = provider_test('incident')
    wait_until(time.monotonic() + 1.1, 'Spacing the two messages to the same Telegram chat.')
    recovery = provider_test('recovery')
    require(incident != recovery, 'Expected two distinct Telegram events.')
    confirm('RECEIVED', 'Has the owner confirmed both Telegram messages and matching IDs in order?')
    provider_test('heartbeat')
    wait_until(time.monotonic() + 120, 'Keep the timer off for the missed-heartbeat test.')
    confirm('DOWN', 'Wait for the owner to confirm a NEW missing-heartbeat email. Delivery may take longer.')
    provider_test('heartbeat')
    recovered = time.monotonic()
    confirm('UP', 'Has the owner received the recovery email?')
    provider_test('failure')
    confirm('FAILED', 'Has the owner received the separate explicit failure email?')
    provider_test('heartbeat')
    confirm('RESTORED', 'Has the owner received the second recovery email?')
    # Avoid a burst of test, acceptance and scheduled pings above the provider limit.
    wait_until(recovered + 61, 'Spacing the activation pings.')


def secrets_from(directory):
    guest_check.protected(directory, directory=True, private=True)
    values = {}
    for name, (filename, _) in TOKENS.items():
        values[name] = config.secure_file(directory / filename, root=True).decode('ascii').strip()
    return providers.validate_credentials(values)


def collect_secrets():
    if os.path.lexists(PRIVATE):
        print('Using the three protected files in /root/offsite-private.')
        return secrets_from(PRIVATE)
    values = {}
    with warnings.catch_warnings():
        # If getpass cannot disable echo, refuse instead of falling back to input().
        warnings.simplefilter('error', getpass.GetPassWarning)
        for name, (_, prompt) in TOKENS.items():
            values[name] = getpass.getpass(prompt + ' (hidden) > ').strip()
    values['heartbeat_token'] = values['heartbeat_token'].removeprefix('https://hc-ping.com/')
    return providers.validate_credentials(values)


def select_secrets(existing):
    if existing is None:
        return collect_secrets()
    reply = input('This handoff is installed and disabled. Type REUSE to keep the installed credentials, '
                  'REPLACE to supply all three again, or press Enter to stop > ').strip()
    if reply == 'REUSE':
        return existing
    require(reply == 'REPLACE', 'Credential selection cancelled. No changes made.')
    return collect_secrets()


def replace_file(destination, data):
    with NamedTemporaryFile(dir=destination.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)


def check_inputs(site, digest):
    """Only a fresh guest or this exact, disabled handoff can be installed."""
    ensure_quiet()
    if os.path.lexists(ETC):
        require(config.secure_file(ETC / 'handoff.sha256', root=True) == (digest + '\n').encode(),
                'A different installation is present. Follow the update guide.')
        require(config.load(ETC / 'config.json', secure=True) == bundle.configuration(site),
                'Installed configuration differs or is enabled. Setup will not replace it.')
        timer_state(False)
        return secrets_from(ETC)
    require(not any(os.path.lexists(p) for p in (APP, STATE))
            and not list(UNITS.glob('offsite-observer*')),
            'Existing observer files found. Use the update or recovery procedure.')
    return None


def bootstrap():
    print('Installing guest prerequisites from configured Debian repositories.', flush=True)
    command(['/usr/bin/apt-get', 'update', '--error-on=any'],
            'Package index update failed. Check the guest repositories and DNS.', timeout=300)
    command(['/usr/bin/apt-get', '-y', '--no-remove', '--no-upgrade', '--no-install-recommends', 'install',
             'ansible-core', 'python3-apt', 'ca-certificates', 'dbus', 'systemd'],
            'Package installation failed. Check guest package health.', timeout=600)


def play(root, name, inputs):
    env = dict(ENV, HOME=str(root), ANSIBLE_CONFIG=str(root / 'deploy/ansible.cfg'),
               ANSIBLE_HOME=str(root / 'ansible'), ANSIBLE_LOCAL_TEMP=str(root / 'local'),
               ANSIBLE_REMOTE_TEMP=str(root / 'remote'), TMPDIR=str(root), ANSIBLE_NOCOLOR='1')
    print('Running guest-local', name, flush=True)
    command(['/usr/bin/ansible-playbook', '-i', 'deploy/inventory.local.yml', 'deploy/' + name,
             '-e', json.dumps(inputs)], 'Local Ansible play failed. See the recovery steps in docs/HOSTING.md.',
            cwd=root, env=env, timeout=600)


def check_source(files):
    """A matching handoff marker alone cannot establish the installed revision."""
    expected = {name for name in bundle.FILES
                if name.startswith('observer/') or name in ('tools/guest_check.py', 'tools/deployment_check.py')}
    actual = {str(p.relative_to(APP)) for p in APP.rglob('*.py')}
    require(actual == expected, 'Installed source set differs. Check for a manual update.')
    for name in expected:
        require((APP / name).read_bytes() == files[name], 'Installed source mismatch.')
    for unit in (WORKER, TIMER):
        require((UNITS / unit).read_bytes() == files['systemd/' + unit], 'Installed unit mismatch.')


def install(root, files, site, digest, values):
    for name in bundle.FILES:
        target = root / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(files[name])
    private = root / 'private'
    private.mkdir(mode=0o700)
    replace_file(private / 'config.json', bundle.encode(bundle.configuration(site)))
    for name, (filename, _) in TOKENS.items():
        replace_file(private / filename, (values[name] + '\n').encode('ascii'))
    deployment_check.validate(private)
    play(root, 'install.yml', {
        'observer_config_file': str(private / 'config.json'),
        'observer_provider_token_file': str(private / 'provider.token'),
        'observer_telegram_chat_file': str(private / 'telegram_chat.token'),
        'observer_heartbeat_token_file': str(private / 'heartbeat.token'),
    })
    timer_state(False)
    guest_check.paths()
    check_source(files)
    require(config.secure_file(ETC / 'config.json', root=True) == (private / 'config.json').read_bytes()
            and secrets_from(ETC) == values, 'Installed inputs do not match the validated settings.')
    deployment_check.validate(ETC)
    replace_file(ETC / 'handoff.sha256', (digest + '\n').encode('ascii'))
    preflight = start_test('offsite-observer-preflight.service')
    require(preflight.get('preflight_valid') is True, 'Sandbox, clock, credentials or state preflight failed.')
    print('Installation verified. Monitoring remains disabled.')


def current_cycle(since):
    values = systemctl('show', '-p', 'Result', '-p', 'ActiveState', '-p', 'ExecMainStartTimestampMonotonic',
                       WORKER, output=True)
    fields = dict(line.split('=', 1) for line in values.splitlines())
    if fields.get('ActiveState') == 'activating':
        return False
    require(fields.get('ActiveState') == 'inactive' and fields.get('Result') == 'success',
            'The scheduled service is unhealthy. Check its unit and journal locally.')
    since = max(since, int(fields['ExecMainStartTimestampMonotonic']))
    report = fresh_report(WORKER, since)
    if report is None:
        return False
    require(accepted(report) and report['outcomes'].get('private_queue') is None,
            'Latest scheduled cycle is unhealthy. Review the reduced service journal locally.')
    return True


def disarm(site):
    """Attempt all three recovery steps even if the manager is unavailable."""
    failed = False
    for action in (lambda: systemctl('disable', '--now', TIMER),
                   lambda: systemctl('stop', WORKER, ACCEPTANCE),
                   lambda: replace_file(ETC / 'config.json', bundle.encode(bundle.configuration(site))),
                   lambda: timer_state(False)):
        try:
            action()
        except (OSError, subprocess.SubprocessError, Stop):
            failed = True
    require(not failed, 'URGENT. Automatic stop incomplete. Check timer, workers and config locally now.')
    print('Timer disabled. Activation flags restored to false. State retained.')


def activate(root, site, values, files):
    confirm('ACTIVATE', 'Enable recurring monitoring every 30 seconds only after all receipts are confirmed?')
    ensure_quiet()
    timer_state(False)
    guest_check.paths()
    check_source(files)
    require(secrets_from(ETC) == values and config.load(ETC / 'config.json', secure=True) == bundle.configuration(site),
            'Inputs changed during the drill. Activation refused.')
    since = time.monotonic_ns() // 1000
    try:
        replace_file(ETC / 'config.json', bundle.encode(bundle.configuration(site, active=True)))
        play(root, 'activate.yml', {'observer_activate': True})
        timer_state(True)
        command(['/usr/bin/journalctl', '--sync'], 'Unable to synchronize the guest journal.')
        require(accepted(fresh_report(ACCEPTANCE, since) or {}), 'Missing healthy acceptance result.')
        print('Waiting for the first scheduled monitoring cycle.', flush=True)
        deadline = time.monotonic() + 65
        while not current_cycle(since):
            require(time.monotonic() < deadline, 'No fresh scheduled result within 65 seconds.')
            time.sleep(2)
        timer_state(True)
    except BaseException:
        disarm(site)
        raise


def status(site, digest, files):
    require(config.secure_file(ETC / 'handoff.sha256', root=True) == (digest + '\n').encode(),
            'Installed handoff does not match this file.')
    require(config.load(ETC / 'config.json', secure=True) == bundle.configuration(site, active=True),
            'Configuration is not active or differs from this file.')
    check_source(files)
    timer_state(True)
    deadline = time.monotonic() + 22
    while not current_cycle(time.monotonic_ns() // 1000 - 90_000_000):
        require(time.monotonic() < deadline, 'No completed scheduled result in the last 90 seconds.')
        time.sleep(1)
    timer_state(True)


@contextmanager
def setup_lock():
    fd = os.open('/run/offsite-observer-setup.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def setup(files, site, digest):
    require(sys.stdin.isatty() and sys.stdout.isatty(), 'Use a private interactive guest console.')
    confirm('INSTALL', 'Dedicated unprivileged LXC, nesting off and public targets approved? '
            'Test guest isolation, then install Debian packages, '
            'the local service and its protected credentials with monitoring off?')
    with setup_lock():
        sandbox_check(files)
        existing = check_inputs(site, digest)
        try:
            values = select_secrets(existing)
        except (OSError, ValueError, getpass.GetPassWarning):
            raise Stop('Could not read valid hidden or protected credentials. Check the private console, '
                       'file permissions, dedicated bot token, numeric chat ID and check UUID. '
                       'No package or service changes were made.') from None
        bootstrap()
        with TemporaryDirectory(prefix='offsite-setup-', dir='/run') as directory:
            root = Path(directory)
            install(root, files, site, digest, values)
            confirm('CHECK', 'Run the four approved outbound HTTPS checks now? No notification is sent by this step.')
            report = start_test('offsite-observer-public-test.service')
            require(report.get('wan_edge') is True and report.get('edge_exposure') is True,
                    'Offsite public checks failed. Verify DNS, TLS, clock and the expected edge behavior.')
            print('Readiness, nonce freshness and both metrics denials passed.')
            drill()
            activate(root, site, values, files)


def interrupted(signum, frame):
    raise KeyboardInterrupt


def run(action, files, revision, site, digest):
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(ENV)
    signal.signal(signal.SIGHUP, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        try:
            guest_check.platform()
            guest_check.paths()
        except (OSError, ValueError, subprocess.SubprocessError):
            raise Stop('Use an unprivileged Debian 12/13 systemd LXC as guest root. Keep nesting off. '
                       'Check paths and account ownership.')
        if action == 'setup':
            bundle.describe(site, revision)
            setup(files, site, digest)
        else:
            status(site, digest, files)
        print('Share this line privately with the owner')
        print('OBSERVER_OK', utc(time.time()), revision, 'timer=active public=healthy heartbeat=accepted '
              'pending=0 dropped=0 private=off')
        return 0
    except Stop as error:
        print('STOP.', error, file=sys.stderr)
    except (KeyboardInterrupt, EOFError):
        print('STOP. Interrupted. Check timer state before retrying.', file=sys.stderr)
    except BlockingIOError:
        print('STOP. Another setup may be in progress.', file=sys.stderr)
    except (ValueError, OSError, TypeError, KeyError, AttributeError, subprocess.SubprocessError,
            getpass.GetPassWarning, RecursionError):
        print('STOP. Check protected inputs, guest services and the recovery guide. Do not share raw logs.',
              file=sys.stderr)
    return 2
