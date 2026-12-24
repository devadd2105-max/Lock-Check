import unittest

from lockcheck.check import check, collect


def sev(**f):
    return sorted(a["severity"] for a in check(f))


class T(unittest.TestCase):
    def test_good(self):
        self.assertEqual(sev(disk_encrypted=True, auto_login=False, lock_seconds=300, firewall_on=True), [])

    def test_bad(self):
        self.assertEqual(sev(disk_encrypted=False, auto_login=True, lock_seconds=0, firewall_on=False),
                         ["high", "high", "medium", "medium"])

    def test_unknown_is_never_fine(self):
        self.assertIn("Not checked", check({})[0]["title"])

    def test_this_machine(self):
        check(collect())


if __name__ == "__main__":
    unittest.main()
