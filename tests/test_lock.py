import unittest
from unittest import mock

from lockcheck import check as module

from lockcheck.check import check, collect, mac_firewall, soonest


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

    def test_timers_and_firewall_states(self):
        self.assertEqual(soonest(900, 60), 60)
        self.assertEqual(soonest(0, 0), 0)
        self.assertIsNone(soonest(None, 0))
        self.assertIsNone(soonest(None, None))
        self.assertTrue(mac_firewall("Firewall is blocking all non-essential incoming connections. (State = 2)"))
        self.assertFalse(mac_firewall("Firewall is disabled. (State = 0)"))
        self.assertIsNone(mac_firewall("odd"))

    def test_one_unread_timer_and_one_off_is_unknown(self):
        def answers(idle, saver):
            return lambda command: idle if "InactivityTimeoutSecs" in command else saver if "ScreenSave" in command else None
        for idle, saver, want in ((None, "0", None), ("", "0", 0), ("300", None, 300), (None, None, None)):
            with mock.patch.object(module, "ps", answers(idle, saver)):
                self.assertEqual(module.windows()["lock_seconds"], want, (idle, saver))

    def test_alert_names_the_machine(self):
        self.assertTrue(all(a["host"] for a in check({"disk_encrypted": False})))


if __name__ == "__main__":
    unittest.main()
