"""Exercise the reviewed verifier and ZIP app offline, using only sample names."""
from contextlib import redirect_stdout, redirect_stderr
from hashlib import sha256
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
from zipfile import ZipFile, BadZipFile

from observer import config
from tools import bundle, pack


ROOT = Path(__file__).resolve().parents[1]
SITE = {'gateway': 'edge.example.org', 'companion': 'peer.example.org'}
REVISION = 'abc0' * 10


class PackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {name: (ROOT / name).read_bytes() for name in bundle.FILES}
        cls.raw = bundle.archive(cls.sources, REVISION, SITE)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / 'Observer.zip'
        self.path.write_bytes(self.raw)

    def test_reproducible_minimal_allowlist(self):
        reverse = dict(reversed(list(self.sources.items())))
        names = dict(reversed(list(SITE.items())))
        self.assertEqual(bundle.archive(reverse, REVISION, names), self.raw)
        with ZipFile(self.path) as package:
            self.assertEqual(package.namelist()[0], 'START-HERE.md')
            self.assertEqual(len(package.infolist()), len(bundle.FILES) + 2)
            self.assertTrue(all(stat.S_ISREG(item.external_attr >> 16)
                                for item in package.infolist()))
            self.assertEqual(json.loads(package.read('site.json')), SITE)
            for name in package.namelist():
                self.assertNotIn('..', name)
                self.assertFalse(name.startswith(('/', '.git', 'tests/', 'canary/')))
                self.assertFalse(name.endswith(('.token', '.pem', '.pyc', '/config.json')))
        self.assertEqual({p.name for p in (ROOT / 'observer').glob('*.py')},
                         {Path(n).name for n in bundle.FILES if n.startswith('observer/')})
        for extra in ('private.token', 'secrets.txt', 'extra.py', '../../config.json'):
            with self.assertRaises(ValueError):
                bundle.archive({**self.sources, extra: b'unsafe'}, REVISION, SITE)
        with self.assertRaises(ValueError):
            bundle.archive(self.sources, '../main', SITE)

    def test_no_endpoint_control_except_two_sibling_names(self):
        for invalid in ('', '127.0.0.1', '1.example.org:443', 'edge.example.org/',
                        'edge.example.org?query', 'a@edge.example.org', 'a.example.org.',
                        'a.example.org\n', 'edge.other.org', 'EDGE.example.org', 'peer.example.org',
                        'edge..example.org', 'é.example.org', 'a' * 64 + '.example.org', False, []):
            with self.subTest(host=invalid), self.assertRaises(ValueError):
                bundle.parse_site(bundle.encode(dict(SITE, gateway=invalid)))
        for bad in (b'null', b'{}', b'[]', b'\x00', b' ' * 1025,
                    b'{"gateway":"edge.example.org","gateway":"a.example.org","companion":"b.example.org"}',
                    bundle.encode(dict(SITE, token='fake')), bundle.encode(dict(SITE, enabled=True)),
                    bundle.encode({'gateway': 'x.example.local', 'companion': 'y.example.local'}),
                    bundle.encode({'gateway': 'api.telegram.org', 'companion': 'x.telegram.org'})):
            with self.assertRaises(ValueError):
                bundle.parse_site(bad)

    def test_built_config_is_public_only_and_defaults_to_disabled(self):
        path = self.root / 'config.json'
        for active in (False, True):
            cfg = bundle.configuration(SITE, active=active)
            path.write_bytes(bundle.encode(cfg))
            self.assertEqual(config.load(path), cfg)
            self.assertIs(cfg['enabled'], active)
            self.assertEqual(cfg['provider'], {'kind': 'telegram_healthchecks', 'contract_verified': active})
            self.assertFalse(cfg['private']['enabled'])
            self.assertEqual(cfg['readiness']['expected'], {'status': 'ok', 'apns_connectivity': 'ok'})
            self.assertEqual(cfg['readiness']['url'], 'https://edge.example.org/health')
            self.assertEqual(cfg['freshness']['url'], 'https://edge.example.org/v1/observer/canary')
            self.assertEqual([n['url'] for n in cfg['negative']],
                             ['https://edge.example.org/metrics', 'https://peer.example.org/metrics'])
            self.assertTrue(all(n['expected'] == 'post_tls_abort' for n in cfg['negative']))

    def test_default_zipapp_from_arbitrary_cwd_is_offline(self):
        # Isolated Python must ignore unrelated modules in the operator's directory.
        (self.root / 'tools.py').write_text('raise AssertionError("unexpected import")\n')
        result = subprocess.run([sys.executable, '-I', '-S', '-B', str(self.path)],
                                cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Offline inspection only', result.stdout)
        self.assertIn(REVISION, result.stdout)
        self.assertIn(sha256(self.raw).hexdigest(), result.stdout)
        self.assertEqual(result.stdout.count('GET https://'), 4)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['Observer.zip', 'tools.py'])

    def test_builder_writes_exclusive_private_output_only(self):
        site = self.root / 'site.json'
        site.write_bytes(bundle.encode(SITE))
        output = self.root / 'new.zip'
        with patch.object(pack, 'source', return_value=(self.sources, REVISION)):
            result = pack.build(output, site)
            self.assertEqual(result, pack.verify(output, result[2]))
            self.assertEqual(output.read_bytes(), self.raw)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                pack.build(output, site)
            with self.assertRaises(ValueError):
                pack.build(ROOT / 'do-not-create.zip', site)
            with self.assertRaises(ValueError):
                pack.build(self.root / 'ignored.zip', ROOT / 'site.json')

    def test_verifier_never_runs_received_code_and_pins_head(self):
        changed = dict(self.sources)
        changed['__main__.py'] = b'raise AssertionError("ran archive")'
        for body in (bundle.archive(changed, REVISION, SITE),
                     bundle.archive(self.sources, 'f'*40, SITE)):
            self.path.write_bytes(body)
            with patch.object(pack, 'source', return_value=(self.sources, REVISION)), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as error:
                self.assertEqual(pack.main(['verify', '--sha256', sha256(body).hexdigest(), str(self.path)]), 2)
                self.assertIn('STOP', error.getvalue())

    def test_owner_digest_is_mandatory_and_binds_both_site_names(self):
        expected = sha256(self.raw).hexdigest()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
            pack.main(['verify', str(self.path)])
        self.assertEqual(failure.exception.code, 2)
        with patch.object(pack, 'source', return_value=(self.sources, REVISION)), \
                redirect_stdout(io.StringIO()) as output:
            self.assertEqual(pack.main(['verify', '--sha256', expected.upper(), str(self.path)]), 0)
            self.assertIn('MATCH.', output.getvalue())
        other = dict(SITE, gateway='different.example.org')
        self.path.write_bytes(bundle.archive(self.sources, REVISION, other))
        # Reject a substituted profile before parsing the ZIP or running Git.
        with patch.object(bundle, 'ZipFile', side_effect=AssertionError('opened untrusted archive')), \
                patch.object(pack, 'source', side_effect=AssertionError('read source')):
            for bad in (None, '', expected[:63], 'x' * 64, expected + ' ', expected):
                with self.subTest(bad=bad), self.assertRaises(bundle.DigestMismatch):
                    pack.verify(self.path, bad)
            with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error:
                self.assertEqual(pack.main(['verify', '--sha256', expected, str(self.path)]), 2)
                self.assertIn('SHA-256 mismatch', error.getvalue())
                self.assertEqual(output.getvalue(), '')

    def test_reject_noncanonical_metadata_duplicates_extras_and_corruption(self):
        cases = [b'prefix' + self.raw, self.raw + b'trailer', self.raw[:-20], b'X' * (bundle.LIMIT + 1)]
        for name in ('START-HERE.md', '../outside', 'private.token'):
            data = io.BytesIO(self.raw)
            with warnings.catch_warnings(), ZipFile(data, 'a') as package:
                warnings.simplefilter('ignore', UserWarning)
                package.writestr(name, b'not allowed')
            cases.append(data.getvalue())
        for body in cases:
            self.path.write_bytes(body)
            with self.assertRaises((ValueError, BadZipFile)):
                bundle.read_archive(self.path)
        self.assertFalse((self.root / 'outside').exists())
