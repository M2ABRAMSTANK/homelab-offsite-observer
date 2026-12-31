"""Run with python3 -I -S -B /root/Observer.zip [setup|status]."""
import argparse
import sys
from zipfile import BadZipFile

from tools import bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', choices=('inspect', 'setup', 'status'), default='inspect')
    args = parser.parse_args()
    try:
        files, revision, site, digest = bundle.read_archive(sys.argv[0])
    except (OSError, ValueError, BadZipFile, RuntimeError, RecursionError):
        print('STOP. Archive unreadable or malformed. Obtain a verified copy.', file=sys.stderr)
        return 2
    if args.action == 'inspect':
        bundle.describe(site, revision)
        print('SHA-256', digest)
        print('Offline inspection only. Verify independently before running setup as root.')
        return 0
    from tools.setup import run
    return run(args.action, files, revision, site, digest)


if __name__ == '__main__':
    raise SystemExit(main())
