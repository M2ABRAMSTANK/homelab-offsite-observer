"""Guest wizard boundary tests. Never start a service or contact a provider."""
from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
import getpass
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch
import warnings

from observer import state
from observer.acceptance import accepted
from tools import bundle, setup


SITE = {'gateway': 'edge.example.org', 'companion': 'peer.example.org'}
VALUES = {'provider_token': '1234567:' + 'x' * 32, 'telegram_chat': '-123456789',
          'heartbeat_token': '00000000-0000-4000-8000-000000000001'}
HEALTHY = {'schema': 1, 'clock_trusted': True, 'provider_heartbeat': True,
           'spool_events': 0, 'spool_dropped': 0,
           'outcomes': {'wan_edge': True, 'edge_exposure': True, 'private_queue': None},
           'incidents': {key: False for key in state.KEYS}}


class GuestWizard(unittest.TestCase):
    def setUp(self):
        output = redirect_stdout(io.StringIO())
        self.screen = output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)
        no_process = patch('subprocess.Popen', side_effect=AssertionError('unexpected process'))
        no_process.start()
        self.addCleanup(no_process.stop)
        self.addCleanup(self.assert_quiet)

    def assert_quiet(self):
        for value in VALUES.values():
            self.assertNotIn(value, self.screen.getvalue())

    def test_hidden_prompts_accept_single_check_url_and_refuse_visible_fallback(self):
        inputs = list(VALUES.values())
        inputs[-1] = 'https://hc-ping.com/' + inputs[-1]
        with patch('os.path.lexists', return_value=False), patch('getpass.getpass', side_effect=inputs):
            self.assertEqual(setup.collect_secrets(), VALUES)
        def fallback(prompt):
            warnings.warn('echo is enabled', getpass.GetPassWarning)
            raise AssertionError('visible prompt')
        with patch('os.path.lexists', return_value=False), patch('getpass.getpass', side_effect=fallback):
            with self.assertRaises(getpass.GetPassWarning):
                setup.collect_secrets()

    def test_protected_files_take_precedence_and_never_silently_fall_back(self):
        folder = Path('/root/offsite-private')
        contents = {folder / filename: VALUES[key].encode('ascii') + b'\n'
                    for key, (filename, _) in setup.TOKENS.items()}
        def read(path, *, root=False):
            self.assertTrue(root)
            return contents[path]
        with patch('os.path.lexists', return_value=True), patch.object(setup.guest_check, 'protected') as safe, \
                patch.object(setup.config, 'secure_file', side_effect=read), \
                patch('getpass.getpass', side_effect=AssertionError('unexpected prompt')):
            self.assertEqual(setup.collect_secrets(), VALUES)
            safe.assert_called_once_with(folder, directory=True, private=True)
            contents[folder / 'heartbeat.token'] = b'invalid'
            with self.assertRaises(ValueError):
                setup.collect_secrets()
            safe.side_effect = ValueError('unsafe')
            with self.assertRaises(ValueError):
                setup.collect_secrets()

    def test_private_atomic_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / 'config.json'
            setup.replace_file(file, b'inert')
            setup.replace_file(file, b'active')
            self.assertEqual(file.read_bytes(), b'active')
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            with patch('os.replace', side_effect=OSError('interrupted')), self.assertRaises(OSError):
                setup.replace_file(file, b'partial')
            self.assertEqual(file.read_bytes(), b'active')
            self.assertEqual(list(file.parent.iterdir()), [file])

    def test_no_install_without_console_and_explicit_consent(self):
        with patch.object(setup.sys.stdin, 'isatty', return_value=False), self.assertRaises(setup.Stop):
            setup.setup({}, SITE, 'dummy')
        with patch.object(setup.sys.stdin, 'isatty', return_value=True), \
                patch.object(setup.sys.stdout, 'isatty', return_value=True), \
                patch('builtins.input', return_value=''), patch.object(setup, 'setup_lock') as lock:
            with self.assertRaises(setup.Stop):
                setup.setup({}, SITE, 'dummy')
            lock.assert_not_called()

    def test_disabled_retry_can_correct_a_mistyped_token_with_explicit_consent(self):
        with patch.object(setup, 'collect_secrets', return_value=VALUES) as collect, \
                patch('builtins.input', side_effect=['', 'REUSE', 'REPLACE']):
            with self.assertRaises(setup.Stop):
                setup.select_secrets(VALUES)
            self.assertEqual(setup.select_secrets(VALUES), VALUES)
            collect.assert_not_called()
            self.assertEqual(setup.select_secrets(VALUES), VALUES)
            collect.assert_called_once()

    def test_guest_isolation_check_uses_only_public_input_and_nonroot_service(self):
        unit = 'systemd/' + setup.WORKER
        data = (Path(__file__).resolve().parents[1] / unit).read_bytes()
        with patch.object(setup, 'command', return_value='credential-readable\n') as command:
            setup.sandbox_check({unit: data})
            command.assert_called_once()
            args = command.call_args.args[0]
            self.assertEqual(args[0], '/usr/bin/systemd-run')
            self.assertTrue({'--collect', '--pipe', '--wait', '--uid=65534', '--gid=65534',
                             '--property=NoNewPrivileges=yes', '--property=ProtectSystem=strict',
                             '--property=ProtectHome=yes', '--property=PrivateDevices=yes',
                             '--property=SocketBindDeny=any', '--property=CapabilityBoundingSet='} <= set(args))
            self.assertEqual([arg for arg in args if 'LoadCredential=' in arg],
                             ['--property=LoadCredential=sample:/etc/debian_version'])
            self.assertNotIn('/etc/offsite-observer', str(args))
            self.assertNotIn('ExecStart=', str(args))
            self.assertEqual(args[-6:-1], ['/usr/bin/python3', '-I', '-S', '-B', '-c'])
            filters = [arg for arg in args if arg.startswith('--property=SystemCallFilter=')]
            self.assertEqual(len(filters), 1)
            self.assertIn(filters[0].removeprefix('--property=') + '\n', data.decode())
            for malformed in (data.replace(b'ProtectSystem=strict\n', b''), data + b'ProtectHome=yes\n'):
                with self.assertRaises(setup.Stop):
                    setup.sandbox_check({unit: malformed})
            command.assert_called_once()

    def test_guest_sandbox_failure_precedes_all_credentials_and_packages(self):
        unit = 'systemd/' + setup.WORKER
        files = {unit: (Path(__file__).resolve().parents[1] / unit).read_bytes()}
        for error in (FileNotFoundError(), subprocess.TimeoutExpired('probe', 40), None):
            with self.subTest(error=error), patch.object(setup.sys.stdin, 'isatty', return_value=True), \
                    patch.object(setup.sys.stdout, 'isatty', return_value=True), \
                    patch.object(setup, 'setup_lock', return_value=nullcontext()), \
                    patch('builtins.input', return_value='INSTALL'), \
                    patch.object(setup, 'command', side_effect=error, return_value=''), \
                    patch.object(setup, 'check_inputs') as existing, \
                    patch.object(setup, 'select_secrets') as supplied, patch.object(setup, 'bootstrap') as apt:
                with self.assertRaisesRegex(setup.Stop, 'Keep nesting off'):
                    setup.setup(files, SITE, 'dummy')
                existing.assert_not_called()
                supplied.assert_not_called()
                apt.assert_not_called()

    def test_source_check_refuses_extra_modules_changed_code_and_modified_timer(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(setup, 'APP', Path(folder) / 'app'), \
                patch.object(setup, 'UNITS', Path(folder) / 'units'):
            files = {n: n.encode('ascii') for n in bundle.FILES}
            for name, data in files.items():
                if name.startswith('systemd/'):
                    target = setup.UNITS / Path(name).name
                elif name.startswith('observer/') or name in ('tools/guest_check.py', 'tools/deployment_check.py'):
                    target = setup.APP / name
                else:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            setup.check_source(files)
            for target in (setup.APP / 'observer/runner.py', setup.UNITS / setup.TIMER, setup.APP / 'unexpected.py'):
                saved = target.read_bytes() if target.exists() else None
                target.write_bytes(b'changed')
                with self.assertRaises(setup.Stop):
                    setup.check_source(files)
                if saved is not None:
                    target.write_bytes(saved)

    def test_no_install_over_active_or_enabled_observer(self):
        for replies in (['offsite-observer.service active'], ['', 'offsite-observer.timer enabled']):
            with patch.object(setup, 'systemctl', side_effect=replies), self.assertRaises(setup.Stop):
                setup.check_inputs(SITE, 'digest')

    def test_fresh_guest_does_not_query_an_unmatched_timer_glob(self):
        def inventory(action, *args, **options):
            if action == 'list-units':
                return ''
            self.assertEqual(action, 'list-unit-files')
            if any(not arg.startswith('--') for arg in args):
                raise setup.Stop('No matching unit files on this guest')
            self.assertIn('--full', args)
            return 'basic.target  static  -\napt-daily.timer   enabled   enabled\n'

        with patch.object(setup, 'systemctl', side_effect=inventory):
            setup.ensure_quiet()

    def test_timer_inventory_accepts_only_one_disabled_observer_or_none(self):
        other = 'apt-daily.timer  enabled enabled\noffsite-observer.service static -\n'
        disabled = setup.TIMER + '   disabled  enabled\n'
        with patch.object(setup, 'systemctl', side_effect=['', other + disabled]):
            setup.ensure_quiet()
        for listing in ('', setup.Stop('manager error'), other + disabled * 2,
                        other + disabled + 'offsite-observer-old.timer disabled -\n',
                        other + setup.TIMER, other + setup.TIMER + ' masked enabled'):
            with self.subTest(listing=listing), \
                    patch.object(setup, 'systemctl', side_effect=['', listing]), self.assertRaises(setup.Stop):
                setup.ensure_quiet()

    def test_only_identical_disabled_install_can_resume(self):
        with patch.object(setup, 'ensure_quiet'), patch('os.path.lexists', return_value=True), \
                patch.object(setup.config, 'secure_file', return_value=b'other\n') as marker, \
                patch.object(setup.config, 'load', return_value=bundle.configuration(SITE, active=True)) as load, \
                patch.object(setup, 'timer_state') as timer, patch.object(setup, 'secrets_from', return_value=VALUES):
            with self.assertRaises(setup.Stop):
                setup.check_inputs(SITE, 'digest')
            marker.return_value = b'digest\n'
            with self.assertRaises(setup.Stop):
                setup.check_inputs(SITE, 'digest')
            timer.assert_not_called()
            load.return_value = bundle.configuration(SITE)
            self.assertEqual(setup.check_inputs(SITE, 'digest'), VALUES)
            timer.assert_called_once_with(False)

    def test_failed_check_never_runs_provider_tests_or_activation(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(setup, 'sandbox_check'), \
                patch.object(setup.sys.stdin, 'isatty', return_value=True), \
                patch.object(setup.sys.stdout, 'isatty', return_value=True), \
                patch.object(setup, 'setup_lock', return_value=nullcontext()), \
                patch.object(setup, 'TemporaryDirectory', return_value=nullcontext(tmp)), \
                patch.object(setup, 'check_inputs'), patch.object(setup, 'select_secrets', return_value=VALUES), \
                patch.object(setup, 'bootstrap'), \
                patch.object(setup, 'install'), patch('builtins.input', side_effect=['INSTALL', 'CHECK']), \
                patch.object(setup, 'start_test', return_value={'wan_edge': True, 'edge_exposure': None}), \
                patch.object(setup, 'drill') as drill, patch.object(setup, 'activate') as activate:
            with self.assertRaises(setup.Stop):
                setup.setup({}, SITE, 'digest')
            drill.assert_not_called()
            activate.assert_not_called()

    def test_first_install_through_status_with_synthetic_guest_and_receipts(self):
        """Exercise the actual file staging, validators and gates. Model the OS and providers."""
        sources = {name: (Path(__file__).resolve().parents[1] / name).read_bytes() for name in bundle.FILES}
        steps = []
        active = False
        latest = {}

        def play(root, name, inputs):
            nonlocal active
            steps.append(name)
            self.assertFalse(active)
            if name == 'activate.yml':
                self.assertEqual(inputs, {'observer_activate': True})
                self.assertTrue(setup.deployment_check.validate(setup.ETC, activation=True)['enabled'])
                latest[setup.ACCEPTANCE] = latest[setup.WORKER] = HEALTHY
                active = True
                return
            self.assertEqual(name, 'install.yml')
            self.assertEqual(set(Path(p).parent for p in inputs.values()), {root / 'private'})
            self.assertEqual(len(inputs), 4)
            self.assertEqual(json.loads((root / 'private/config.json').read_bytes()), bundle.configuration(SITE))
            for filename, data in sources.items():
                self.assertEqual((root / filename).read_bytes(), data)
            shutil.copytree(root / 'private', setup.ETC)
            shutil.copytree(root / 'observer', setup.APP / 'observer')
            (setup.APP / 'tools').mkdir()
            for helper in ('guest_check.py', 'deployment_check.py'):
                shutil.copyfile(root / 'tools' / helper, setup.APP / 'tools' / helper)
            for unit in (setup.WORKER, setup.TIMER):
                shutil.copyfile(root / 'systemd' / unit, setup.UNITS / unit)

        def systemctl(action, *args, **kwargs):
            if action == 'list-units':
                return ''
            if action == 'list-unit-files':
                return 'basic.target static -\n' + ((setup.TIMER + ' disabled') if setup.ETC.exists() else '')
            if action == 'show':
                if args[-1] == setup.WORKER:
                    return 'ActiveState=inactive\nResult=success\nExecMainStartTimestampMonotonic=1\n'
                self.assertEqual(args[-1], setup.TIMER)
                return 'LoadState=loaded\n' + ('ActiveState=active\nUnitFileState=enabled' if active
                                                else 'ActiveState=inactive\nUnitFileState=disabled')
            self.assertEqual(action, 'start')
            self.assertFalse(active)
            unit = args[0]
            if unit.endswith('-preflight.service'):
                latest[unit] = {'preflight_valid': True}
            elif unit.endswith('-public-test.service'):
                latest[unit] = {'wan_edge': True, 'edge_exposure': True}
            else:
                event = unit.split('@')[1].split('.')[0]
                steps.append(event)
                latest[unit] = {'action': event, 'transport_accepted': True,
                                'event_id': ('a' if event == 'incident' else 'b') * 32}

        def command(argv, *args, **kwargs):
            if argv[0] == '/usr/bin/systemd-run':
                self.assertEqual(steps, [])
                steps.append('sandbox')
                return 'credential-readable\n'
            self.assertEqual(argv[0], '/usr/bin/journalctl')
            if argv[-1] == '--sync':
                return
            return json.dumps({'MESSAGE': json.dumps(latest[argv[-1]]), '_SYSTEMD_UNIT': argv[-1],
                               '__MONOTONIC_TIMESTAMP': str(setup.time.monotonic_ns() // 1000)})

        read = setup.config.secure_file
        safe = setup.guest_check.protected
        replies = 'INSTALL CHECK TEST RECEIVED DOWN UP FAILED RESTORED ACTIVATE'.split()
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            with patch.multiple(setup, ETC=base / 'etc', APP=base / 'app', UNITS=base / 'units',
                                PRIVATE=base / 'private', STATE=base / 'state', play=play,
                                command=command, systemctl=systemctl, setup_lock=nullcontext,
                                TemporaryDirectory=lambda **kw: tempfile.TemporaryDirectory(dir=folder)), \
                    patch.object(setup.guest_check, 'paths'), \
                    patch.object(setup.guest_check, 'protected', lambda p, **kw: safe(p, uid=os.getuid(), **kw)), \
                    patch.object(setup.config, 'secure_file', lambda p, **kw: read(p)), \
                    patch.object(setup.sys.stdin, 'isatty', return_value=True), \
                    patch.object(setup.sys.stdout, 'isatty', return_value=True), \
                    patch('getpass.getpass', side_effect=list(VALUES.values())), \
                    patch.object(setup, 'bootstrap') as bootstrap, patch.object(setup, 'wait_until'), \
                    patch('builtins.input', side_effect=replies) as answer:
                setup.UNITS.mkdir()
                setup.setup(sources, SITE, 'd' * 64)
                self.assertTrue(active)
                bootstrap.assert_called_once()
                self.assertEqual(answer.call_count, len(replies))
                self.assertEqual(steps, ['sandbox', 'install.yml', 'incident', 'recovery', 'heartbeat', 'heartbeat',
                                         'failure', 'heartbeat', 'activate.yml'])
                self.assertEqual(setup.secrets_from(setup.ETC), VALUES)
                self.assertEqual({p.name for p in base.iterdir()}, {'etc', 'app', 'units'})
                setup.status(SITE, 'd' * 64, sources)
                with self.assertRaises(setup.Stop):
                    setup.status(SITE, 'e' * 64, sources)
                active = False
                with self.assertRaises(setup.Stop):
                    setup.status(SITE, 'd' * 64, sources)

    def test_each_drill_receipt_is_required_and_pings_are_spaced(self):
        prompts = ['TEST', 'RECEIVED', 'DOWN', 'UP', 'FAILED', 'RESTORED']
        actions = ['incident', 'recovery', 'heartbeat', 'heartbeat', 'failure', 'heartbeat']
        for count, sent in enumerate((0, 2, 3, 4, 5, 6, 6)):
            with patch('builtins.input', side_effect=prompts[:count] + ['']), \
                    patch.object(setup, 'provider_test', side_effect=actions) as provider, \
                    patch.object(setup, 'wait_until') as wait, patch.object(setup.time, 'monotonic', return_value=5):
                if count == len(prompts):
                    setup.drill()
                    self.assertEqual([args.args[0] for args in wait.call_args_list], [6.1, 125, 66])
                else:
                    with self.assertRaises(setup.Stop):
                        setup.drill()
                self.assertEqual(provider.call_args_list, [call(action) for action in actions[:sent]])

    def test_wrong_action_missing_event_and_provider_failure_block_acceptance(self):
        for report in ({'action': 'incident', 'transport_accepted': False},
                       {'action': 'incident', 'transport_accepted': True, 'event_id': 'invalid'},
                       {'action': 'recovery', 'transport_accepted': True, 'event_id': 'a' * 32}):
            with patch.object(setup, 'start_test', return_value=report), self.assertRaises(setup.Stop):
                setup.provider_test('incident')
        with patch('builtins.input', return_value='TEST'), \
                patch.object(setup, 'provider_test', return_value='a' * 32), self.assertRaises(setup.Stop):
            setup.drill()

    def test_bad_credential_stops_before_package_changes_and_redacts_input(self):
        with patch.object(setup.sys.stdin, 'isatty', return_value=True), \
                patch.object(setup, 'sandbox_check'), \
                patch.object(setup.sys.stdout, 'isatty', return_value=True), \
                patch.object(setup, 'setup_lock', return_value=nullcontext()), \
                patch.object(setup, 'check_inputs', return_value=None), \
                patch.object(setup, 'collect_secrets', side_effect=ValueError(VALUES['provider_token'])), \
                patch.object(setup, 'bootstrap') as apt, patch('builtins.input', return_value='INSTALL'):
            with self.assertRaisesRegex(setup.Stop, 'protected credentials') as error:
                setup.setup({}, SITE, 'digest')
            self.assertNotIn(VALUES['provider_token'], str(error.exception))
            apt.assert_not_called()

    def test_guest_prerequisites_only_and_no_credential_values_in_play_arguments(self):
        inputs = {'observer_provider_token_file': '/run/fixture/private/provider.token'}
        with patch.object(setup, 'command') as command:
            setup.bootstrap()
            setup.play(Path('/run/fixture'), 'install.yml', inputs)
        index, install, play = command.call_args_list
        self.assertEqual(index.args[0], ['/usr/bin/apt-get', 'update', '--error-on=any'])
        self.assertEqual(install.args[0], ['/usr/bin/apt-get', '-y', '--no-remove', '--no-upgrade',
                                           '--no-install-recommends', 'install', 'ansible-core',
                                           'python3-apt', 'ca-certificates', 'dbus', 'systemd'])
        self.assertEqual(play.args[0][:-1], ['/usr/bin/ansible-playbook', '-i', 'deploy/inventory.local.yml',
                                               'deploy/install.yml', '-e'])
        self.assertEqual(json.loads(play.args[0][-1]), inputs)
        self.assertNotIn('SSH_AUTH_SOCK', play.kwargs['env'])
        for secret in VALUES.values():
            self.assertNotIn(secret, str(command.call_args_list))

    def test_timeout_stops_the_group_and_returns_only_fixed_operator_guidance(self):
        private = '/run/fixture/private/provider.token'
        with patch('subprocess.Popen') as spawn, patch.object(setup.os, 'killpg') as stop:
            proc = spawn.return_value.__enter__.return_value
            proc.communicate.side_effect = subprocess.TimeoutExpired(
                ['play', private], 600, output=VALUES['provider_token'].encode())
            with self.assertRaisesRegex(setup.Stop, 'Timed out after 600 seconds. Local Ansible') as issue:
                setup.play(Path('/run/fixture'), 'install.yml', {'observer_provider_token_file': private})
            stop.assert_called_once_with(proc.pid, setup.signal.SIGKILL)
            self.assertTrue(spawn.call_args.kwargs['start_new_session'])
            self.assertNotIn(private, str(issue.exception))
            self.assertNotIn(VALUES['provider_token'], str(issue.exception))
            self.assertTrue(issue.exception.__suppress_context__)

    def test_journal_requires_the_right_unit_a_fresh_timestamp_and_latest_result(self):
        def entry(unit, stamp, message):
            return json.dumps({'_SYSTEMD_UNIT': unit, '__MONOTONIC_TIMESTAMP': str(stamp), 'MESSAGE': message})
        old = entry(setup.WORKER, 98, json.dumps(HEALTHY))
        wrong = entry(setup.ACCEPTANCE, 101, json.dumps(HEALTHY))
        fresh = entry(setup.WORKER, 101, json.dumps(HEALTHY))
        with patch.object(setup, 'command', return_value=old + '\n' + wrong) as command:
            self.assertIsNone(setup.fresh_report(setup.WORKER, 99))
            command.return_value += '\n' + fresh
            self.assertEqual(setup.fresh_report(setup.WORKER, 99), HEALTHY)
            command.return_value += '\n' + entry(setup.WORKER, 102, 'malformed')
            with self.assertRaises(setup.Stop):
                setup.fresh_report(setup.WORKER, 99)

    def test_healthy_evidence_is_typed_and_complete(self):
        self.assertTrue(accepted(HEALTHY))
        for key, bad in [('schema', True), ('provider_heartbeat', 1), ('spool_events', False),
                         ('spool_dropped', 0.0), ('incidents', {}), ('outcomes', None)]:
            self.assertFalse(accepted(dict(HEALTHY, **{key: bad})))
        for key in ('incidents', 'outcomes'):
            for field in HEALTHY[key]:
                changed = deepcopy(HEALTHY)
                del changed[key][field]
                self.assertFalse(accepted(changed))
                changed[key][field] = 0
                self.assertFalse(accepted(changed))

    def test_failed_or_running_worker_cannot_reuse_previous_health(self):
        values = 'Result=success\nActiveState=inactive\nExecMainStartTimestampMonotonic=123\n'
        with patch.object(setup, 'systemctl', return_value=values) as show, \
                patch.object(setup, 'fresh_report', return_value=HEALTHY) as report:
            self.assertTrue(setup.current_cycle(90))
            report.assert_called_once_with(setup.WORKER, 123)
            show.return_value = values.replace('inactive', 'activating')
            self.assertFalse(setup.current_cycle(90))
            show.return_value = values.replace('success', 'exit-code')
            with self.assertRaises(setup.Stop):
                setup.current_cycle(90)
            report.assert_called_once()

    def test_failed_activation_restores_both_flags_and_stops_timer_and_workers(self):
        for failure in (setup.Stop('play failed'), KeyboardInterrupt(), None):
            with patch('builtins.input', return_value='ACTIVATE'), patch.object(setup, 'ensure_quiet'), \
                    patch.object(setup.guest_check, 'paths'), patch.object(setup, 'check_source'), \
                    patch.object(setup, 'timer_state') as timer, patch.object(setup, 'systemctl') as ctl, \
                    patch.object(setup, 'secrets_from', return_value=VALUES), \
                    patch.object(setup.config, 'load', return_value=bundle.configuration(SITE)), \
                    patch.object(setup, 'play', side_effect=failure), patch.object(setup, 'command'), \
                    patch.object(setup, 'fresh_report', return_value=HEALTHY), \
                    patch.object(setup, 'current_cycle', side_effect=setup.Stop('scheduled failure')), \
                    patch.object(setup, 'replace_file') as save:
                with self.assertRaises((setup.Stop, KeyboardInterrupt)):
                    setup.activate(Path('/unused'), SITE, VALUES, {})
                self.assertEqual([json.loads(c.args[1]) for c in save.call_args_list],
                                 [bundle.configuration(SITE, active=True), bundle.configuration(SITE)])
                self.assertEqual(ctl.call_args_list, [call('disable', '--now', setup.TIMER),
                                                      call('stop', setup.WORKER, setup.ACCEPTANCE)])
                self.assertEqual(timer.call_args_list[-1], call(False))

    def test_all_recovery_actions_attempted_if_systemctl_fails(self):
        with patch.object(setup, 'systemctl', side_effect=setup.Stop('unavailable')) as ctl, \
                patch.object(setup, 'replace_file') as save, patch.object(setup, 'timer_state') as state_check:
            with self.assertRaisesRegex(setup.Stop, 'URGENT'):
                setup.disarm(SITE)
            self.assertEqual(ctl.call_count, 2)
            self.assertEqual(json.loads(save.call_args.args[1]), bundle.configuration(SITE))
            state_check.assert_called_once_with(False)
