"""Exercise the real coverage driver with offline substitutes for Go, Docker and Specter."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import time
import unittest


class CheckoutLockTests(unittest.TestCase):
    def test_concurrent_targets_keep_their_own_verdict(self):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            shutil.copy(source / 'Makefile', root)
            (root / 'scripts').mkdir()
            driver = Path('scripts/strict-coverage.sh')
            text = (source / driver).read_text()
            # Only replace the live setup. A second stream marks the loopback run.
            begin = text.index('  # Unsupported publication')
            end = text.index('fi\nspecter ingest', begin)
            (root / driver).write_text(text[:begin] + '  streams+=(--go-test fixture)\n' + text[end:])
            (root / driver).chmod(0o700)
            for name, code in {
                'go': 'echo "$RUN" >> builds; echo "$RUN"',
                'flock': 'touch "$RUN.waiting"; exec "$REAL_FLOCK" "$@"',
                'specter': """
case "$1" in
  ingest)
    if [[ "$*" == *fixture* ]]; then echo live; else echo offline; fi > "${!#}" ;;
  coverage)
    [[ $2 == --strict ]]
    touch "$RUN.reading"
    for i in {1..200}; do [[ -f proceed ]] && break; sleep .05; done
    cat .specter-results.json > "$RUN.result"
    grep -qx live "$RUN.result" ;;
  *) exit 1 ;;
esac""",
            }.items():
                path = root / name
                path.write_text('#!/bin/bash\nset -eu\n' + code + '\n')
                path.chmod(0o700)

            def start(run, target):
                env = dict(os.environ, PATH=work + ':' + os.environ['PATH'], RUN=run,
                           REAL_FLOCK=shutil.which('flock'))
                return subprocess.Popen(['make', '-s', target], cwd=root, env=env,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            def await_file(name):
                for _ in range(200):
                    if (root / name).exists():
                        return
                    time.sleep(.02)
                self.fail('missing ' + name)

            children = [start('offline', 'spec-coverage-strict')]
            try:
                await_file('offline.reading')
                children.extend([start('live', 'spec-coverage-loopback'), start('ingest', 'spec-ingest')])
                await_file('live.waiting')
                await_file('ingest.waiting')
                self.assertNotEqual(subprocess.run(['flock', '-n', '.', 'true'], cwd=root).returncode, 0)
                self.assertEqual(set((root / 'builds').read_text().splitlines()), {'offline'})
            finally:
                (root / 'proceed').touch()
                codes = [child.wait(timeout=15) for child in children]
            self.assertEqual(codes, [2, 0, 0])
            self.assertEqual((root / 'offline.result').read_text(), 'offline\n')
            self.assertEqual((root / 'live.result').read_text(), 'live\n')
            self.assertFalse((root / 'ingest.reading').exists())
