"""Exercise the snapshot readers with synthetic dpkg-deb tar streams and RPM query rows."""
import io
import tarfile
import unittest

from candidate_checks import FRAGMENT, check_deb_sudoers, check_rpm_sudoers


def tar(name, data=b'', mode=0o440, uid=0, gid=0, kind=tarfile.REGTYPE, count=1):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as archive:
        for _ in range(count):
            entry = tarfile.TarInfo('.' + name)
            entry.type, entry.mode, entry.uid, entry.gid = kind, mode, uid, gid
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


class PackagePolicyTests(unittest.TestCase):
    def test_deb(self):
        control = tar('/conffiles', (FRAGMENT + '\n').encode())
        files = tar(FRAGMENT)
        self.assertEqual(check_deb_sudoers(files, control),
                         dict(path=FRAGMENT, mode=0o440, uid=0, gid=0, conffile=True))
        for changes in [dict(mode=0o640), dict(mode=0o4440), dict(uid=1), dict(gid=1),
                        dict(kind=tarfile.SYMTYPE), dict(count=0), dict(count=2)]:
            with self.subTest(changes=changes), self.assertRaises((ValueError, AssertionError)):
                check_deb_sudoers(tar(FRAGMENT, **changes), control)
        for conf in [b'', (FRAGMENT + '\n').encode() * 2]:
            with self.assertRaises(AssertionError):
                check_deb_sudoers(files, tar('/conffiles', conf))

    def test_rpm(self):
        good = [FRAGMENT, str(0o100440), 'root', 'root', '1']
        row = '\t'.join(good)
        check_rpm_sudoers(row)
        for index, value in [(0, '/other'), (1, str(0o100640)), (1, str(0o104440)), (1, str(0o120440)),
                             (2, 'user'), (3, 'user'), (4, '0'), (4, '65')]:
            changed = good.copy()
            changed[index] = value
            with self.subTest(row=changed), self.assertRaises((ValueError, AssertionError)):
                check_rpm_sudoers('\t'.join(changed))
        for bad in ['', row + '\n' + row, FRAGMENT]:
            with self.assertRaises(ValueError):
                check_rpm_sudoers(bad)
