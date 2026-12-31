"""No network, root operations or real credentials are needed."""
import os
import io
import json
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import socket
import stat
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from observer import checks, config, providers, runner, transport
from observer.__main__ import main


ROOT = Path(__file__).resolve().parents[1]


class SystemdCredentials(unittest.TestCase):
    def read_as_service(self, folder, entries, *, uid=0, mode=0o440, links=1):
        acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *e) for e in entries)
        meta = SimpleNamespace(st_uid=uid, st_mode=stat.S_IFREG | mode, st_nlink=links, st_size=5)
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / 'config'
            local.write_bytes(b'hello')
            fd = os.open(local, os.O_RDONLY)
            with patch.dict(os.environ, CREDENTIALS_DIRECTORY=folder), \
                    patch('os.getuid', return_value=997), patch('os.open', return_value=fd), \
                    patch('os.fstat', return_value=meta), \
                    patch('os.getxattr', return_value=acl, create=True):
                return config.secure_file(Path(folder) / 'config')

    def test_systemd_named_user_read_acl_and_chown_fallback(self):
        folder = '/run/credentials/offsite-observer-preflight.service'
        unused = 0xffffffff
        acl = [(1, 4, unused), (2, 4, 997), (4, 0, unused), (16, 4, unused), (32, 0, unused)]
        self.assertEqual(self.read_as_service(folder, acl), b'hello')
        self.assertEqual(self.read_as_service(folder, [], uid=997, mode=0o400), b'hello')
        for other in ([], acl[:-1], acl + [(2, 4, 999)], acl[:1] + [(2, 4, 998)] + acl[2:],
                      acl[:2] + [(4, 4, unused)] + acl[3:]):
            with self.assertRaises(ValueError):
                self.read_as_service(folder, other)
        for options in ({'uid': 998}, {'mode': 0o444}, {'mode': 0o640}, {'links': 2}):
            with self.assertRaises(ValueError):
                self.read_as_service(folder, acl, **options)
        for wrong in ('/etc/offsite-observer', '/run/credentials/unrelated.service'):
            with self.assertRaises(ValueError):
                self.read_as_service(wrong, acl)


class PublicRouting(unittest.TestCase):
    def test_public_unit_needs_no_provider_tokens_and_keeps_state_untouched(self):
        cfg = config.load(ROOT / 'config.telegram.example.json')
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, CREDENTIALS_DIRECTORY=directory), \
                patch('os.geteuid', return_value=1000), patch('observer.runner.clock_trusted', return_value=True), \
                patch('observer.providers.credentials', side_effect=AssertionError('provider token')), \
                patch('observer.__main__.cycle', side_effect=AssertionError('state')), \
                patch('observer.runner.probe', return_value=({}, True, None, True)) as probes, \
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            path = Path(directory) / 'config'
            path.write_text(json.dumps(cfg))
            path.chmod(0o600)
            args = ['--config', str(path), '--public-test']
            self.assertEqual(main(args), 0)
            self.assertEqual(json.loads(output.getvalue())['provider_requests'], 0)
            self.assertEqual(probes.call_args.args[1], {})
            probes.return_value = ({}, True, None, None)
            self.assertEqual(main(args), 2)
            cfg['private']['enabled'] = True
            path.write_text(json.dumps(cfg))
            self.assertEqual(main(args), 2)
            self.assertEqual(probes.call_count, 2)

    def test_public_only_is_required_in_both_probe_phases(self):
        cfg = config.load(ROOT / 'config.telegram.example.json')
        def fake(jobs, timeout):
            self.assertTrue(all(job['public_only'] for job in jobs.values()))
            return {key: transport.Response('post_tls_eof', tls=True) for key in jobs}
        with patch('observer.runner.parallel', side_effect=fake) as calls, \
                patch('observer.runner.validate', return_value=True):
            runner.probe(cfg, {}, True, float('inf'))
        self.assertEqual(calls.call_count, 2)

    def test_send_failure_after_handshake_does_not_pass_abort(self):
        with patch('observer.transport.public_socket'), patch('ssl.create_default_context') as ctx:
            ctx.return_value.wrap_socket.return_value.sendall.side_effect = ConnectionResetError()
            response = transport.request('https://edge.example.org/metrics', negative=True, public_only=True)
        self.assertIsNone(checks.negative(response, {'expected': 'post_tls_abort'}))

    def test_direct_connection_uses_only_vetted_numeric_answer(self):
        answer = (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('1.1.1.1', 443))
        with patch('socket.getaddrinfo', return_value=[answer]) as dns, patch('socket.socket') as create:
            connection = transport.public_socket('monitor.example.org', 443, 3)
            dns.assert_called_once()
            self.assertIs(connection, create.return_value)
            connection.connect.assert_called_once_with(answer[4])

    def test_mixed_local_special_and_ambiguous_answers_never_connect(self):
        for ip in ('127.0.0.1', '0.0.0.0', '169.254.169.254', '192.168.1.1', '10.0.0.1',
                   '100.64.0.1', '224.0.0.1', '::1', 'fe80::1', 'fc00::2', 'ff02::1',
                   '::ffff:192.168.1.1', '2002:c0a8:0101::', '64:ff9b::a00:1'):
            family = socket.AF_INET6 if ':' in ip else socket.AF_INET
            answers = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('1.1.1.1', 443)),
                       (family, socket.SOCK_STREAM, 6, '', (ip, 443))]
            with self.subTest(ip=ip), patch('socket.getaddrinfo', return_value=answers), \
                    patch('socket.socket', side_effect=AssertionError('network')):
                with self.assertRaises(ValueError):
                    transport.public_socket('monitor.example.org', 443, 1)

    def test_native_providers_require_public_resolution(self):
        self.assertTrue(providers.heartbeat_request({'heartbeat_token': 'synthetic'})['public_only'])
        job = providers.event_request({'observer_id': 'test'}, {'provider_token': 'x', 'telegram_chat': '1'},
                                      {'key': 'test', 'event': 'incident', 'at': 'now', 'id': 'test'})
        self.assertTrue(job['public_only'])

    def test_explicit_abort_class_accepts_only_zero_http_bytes_after_tls(self):
        spec = {'expected': 'post_tls_abort', 'statuses': []}
        for kind in ('post_tls_eof', 'post_tls_reset'):
            self.assertTrue(checks.negative(transport.Response(kind, tls=True), spec))
            self.assertFalse(checks.negative(transport.Response(kind, tls=True, status=200), spec))
            self.assertIsNone(checks.negative(transport.Response(kind), spec))
        for kind in ('timeout', 'network_error', 'tls_error', 'invalid_response'):
            self.assertIsNone(checks.negative(transport.Response(kind, tls=True), spec))
        self.assertFalse(checks.negative(transport.Response('http', tls=True, status=403), spec))
        self.assertFalse(checks.negative(transport.Response('post_tls_reset', tls=True),
                                         {'expected': 'post_tls_eof'}))
