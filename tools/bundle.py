"""The handoff ZIP is reproducible from one revision and two public DNS names."""
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import stat
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from observer.checks import json_object


# No recursive directory walk. Never include an inventory, credential, private
# config, checkout metadata, test image or executable supplied by the sender.
FILES = (
    'START-HERE.md', 'SECURITY.md', '__main__.py',
    'config.example.json', 'config.telegram.example.json',
    'deploy/activate.yml', 'deploy/ansible.cfg', 'deploy/install.yml',
    'deploy/inventory.local.yml', 'deploy/templates/credentials.conf.j2',
    'docs/CONFIGURATION.md', 'docs/DEPLOYMENT.md', 'docs/DESIGN.md',
    'docs/HOSTING.md', 'docs/OPERATIONS.md', 'docs/REVIEW.md', 'docs/VALIDATION.md',
    'observer/__init__.py', 'observer/__main__.py', 'observer/acceptance.py',
    'observer/checks.py', 'observer/config.py', 'observer/provider_test.py',
    'observer/providers.py', 'observer/runner.py', 'observer/state.py', 'observer/transport.py',
    'systemd/offsite-observer.service', 'systemd/offsite-observer.timer',
    'tools/__init__.py', 'tools/bundle.py', 'tools/deployment_check.py',
    'tools/guest_check.py', 'tools/pack.py', 'tools/setup.py',
)
LIMIT = 1024 * 1024


def parse_site(raw):
    if len(raw) > 1024:
        raise ValueError('invalid site size')
    site = json_object(raw)
    if type(site) is not dict or set(site) != {'gateway', 'companion'}:
        raise ValueError('expected exactly two hostnames')
    for host in site.values():
        if (type(host) is not str or len(host) > 253
                or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2,}[a-z]{2,63}', host)
                or host.endswith(('.invalid', '.test', '.localhost', '.example', '.internal', '.local', '.onion'))
                or host in ('api.telegram.org', 'hc-ping.com')):
            raise ValueError('invalid public hostname')
    if (site['gateway'] == site['companion']
            or site['gateway'].split('.', 1)[1] != site['companion'].split('.', 1)[1]):
        raise ValueError('two distinct sibling hosts required')
    return site


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('ascii')


def configuration(site, *, active=False):
    """Only the two approved hostnames vary. No executable settings in site.json."""
    site = parse_site(encode(site))
    edge = 'https://' + site['gateway']
    return {
        'schema': 1, 'enabled': active, 'observer_id': 'offsite-observer',
        'readiness': {'url': edge + '/health', 'expected': {'status': 'ok', 'apns_connectivity': 'ok'}},
        'freshness': {'url': edge + '/v1/observer/canary'},
        'negative': [
            {'name': key + '_metrics', 'url': 'https://' + site[key] + '/metrics',
             'expected': 'post_tls_abort', 'statuses': []}
            for key in ('gateway', 'companion')
        ],
        'private': {'enabled': False, 'url': 'https://unused.example.invalid/v1/observer/heartbeat',
                    'socks_port': 1055, 'max_pending_seconds': 60},
        'provider': {'kind': 'telegram_healthchecks', 'contract_verified': active},
    }


def describe(site, revision):
    cfg = configuration(site)
    print('Source commit', revision)
    print('Public checks only. Inspect these destinations with the monitoring owner.')
    print('GET', cfg['readiness']['url'], '   expect exact healthy JSON')
    print('GET', cfg['freshness']['url'], '   expect a fresh nonce and UTC time')
    for item in cfg['negative']:
        print('GET', item['url'], '   expect a TLS connection closed without HTTP data')
    print('POST api.telegram.org and hc-ping.com for alerts and liveness.')
    print('No inbound service, tunnel, private queue, host access or auto-update.')


def archive(files, revision, site):
    if set(files) != set(FILES) or not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('unexpected source set')
    data = dict(files, **{'SOURCE.txt': (revision + '\n').encode('ascii'),
                          'site.json': encode(parse_site(encode(site)))})
    output = io.BytesIO()
    with ZipFile(output, 'w', compression=ZIP_STORED, allowZip64=False) as z:
        for name in ('START-HERE.md', *sorted(set(data) - {'START-HERE.md'})):
            info = ZipInfo(name, (2024, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            z.writestr(info, data[name])
    result = output.getvalue()
    if len(result) > LIMIT:
        raise ValueError('bundle too large')
    return result


class DigestMismatch(ValueError):
    """The received bytes differ from the independently authenticated digest."""


def read_archive(path, *, expected_digest=None):
    """Use one bounded snapshot for inspection and the setup source copy."""
    with Path(path).open('rb') as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('archive too large')
    digest = sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest.lower():
        raise DigestMismatch('unexpected ZIP digest')
    with ZipFile(io.BytesIO(raw)) as z:
        entries = z.infolist()
        expected = set(FILES) | {'SOURCE.txt', 'site.json'}
        if (len(entries) != len(expected) or {e.filename for e in entries} != expected
                or any(e.compress_type != ZIP_STORED or e.flag_bits or e.file_size != e.compress_size
                       for e in entries) or sum(e.file_size for e in entries) > LIMIT):
            raise ValueError('unexpected archive entries')
        site = parse_site(z.read('site.json'))
        revision = z.read('SOURCE.txt').decode('ascii').strip()
        files = {name: z.read(name) for name in FILES}
    if archive(files, revision, site) != raw:
        raise ValueError('noncanonical archive')
    return files, revision, site, digest
