"""Build or compare a ZIP from an independently reviewed Git checkout."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
from zipfile import BadZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import bundle


def git(*args):
    return subprocess.run(['git', '--no-replace-objects', '-C', str(ROOT), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout


def source():
    revision = git('rev-parse', '--verify', 'HEAD^{commit}').decode('ascii').strip()
    git('diff', '--quiet', revision, '--', *bundle.FILES)
    files = {name: git('cat-file', 'blob', revision + ':' + name) for name in bundle.FILES}
    # Check source identity even if Git filters or index flags conceal a difference.
    for name, data in files.items():
        local = ROOT / name
        if local.resolve() != local or local.read_bytes() != data:
            raise ValueError('use a clean reviewed checkout')
    return files, revision


def build(path, site_path):
    if path.resolve().is_relative_to(ROOT) or site_path.resolve().is_relative_to(ROOT):
        raise ValueError('keep site and ZIP outside the checkout')
    with site_path.open('rb') as stream:
        site = bundle.parse_site(stream.read(1025))
    files, revision = source()
    raw = bundle.archive(files, revision, site)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as output:
        output.write(raw)
    return site, revision, sha256(raw).hexdigest()


def verify(path, expected_digest):
    # No imports or extraction from the ZIP. Trust the reviewed checkout ONLY.
    if not isinstance(expected_digest, str) or len(expected_digest) != 64:
        raise bundle.DigestMismatch('expected the full SHA-256')
    received, stated, site, digest = bundle.read_archive(path, expected_digest=expected_digest)
    files, revision = source()
    if stated != revision or files != received:
        raise ValueError('archive differs from HEAD')
    return site, revision, digest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    create = sub.add_parser('build')
    create.add_argument('--site', type=Path, required=True)
    create.add_argument('zip', type=Path)
    compare = sub.add_parser('verify', allow_abbrev=False)
    compare.add_argument('--sha256', required=True, help='full ZIP hash authenticated with the owner')
    compare.add_argument('zip', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == 'build':
            site, revision, digest = build(args.zip, args.site)
            print('Built from the committed allowlist. Keep the ZIP private.')
        else:
            site, revision, digest = verify(args.zip, args.sha256)
            print('MATCH. The ZIP matches the supplied SHA-256 and every source byte matches HEAD.')
        print('SHA-256', digest)
        bundle.describe(site, revision)
        return 0
    except bundle.DigestMismatch:
        print('STOP. ZIP SHA-256 mismatch. Confirm the full hash with the owner independently.', file=sys.stderr)
        return 2
    except (ValueError, OSError, BadZipFile, subprocess.SubprocessError, RecursionError, RuntimeError):
        print('STOP. Check the site format, ZIP, output path and reviewed Git revision.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
