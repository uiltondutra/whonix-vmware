"""Naming each pair's LAN segment in VMware's preferences."""

import os
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (keeps the tests away from the real home folder)

from whonix_vmware import prefs

PVN = "52 31 bb 96 53 8e c1 77-77 9f 2c 26 93 5c c9 20"
OTHER = "52 1c 77 04 fa 67 29 ff-fc c3 fc fe fc b8 52 84"
EXISTING = ('.encoding = "UTF-8"\n'
            'prefvmx.defaultVMPath = "/home/u/VMs"\n'
            'pref.namedPVNs.count = "1"\n'
            'pref.namedPVNs0.name = "LAN Segment 1"\n'
            f'pref.namedPVNs0.pvnID = "{OTHER}"\n'
            'pref.autoFit = "TRUE"\n')


class NameSegmentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.file = Path(self.tmp.name) / ".vmware" / "preferences"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, text: str) -> None:
        self.file.parent.mkdir()
        self.file.write_text(text)
        self.file.chmod(0o600)

    def test_adds_a_segment_and_keeps_everything_else(self):
        self.write(EXISTING)
        prefs.name_segment("Whonix Whonix-LXQt-18.2.4.3", PVN, self.file)
        self.assertEqual(self.file.read_text(), EXISTING.replace('count = "1"', 'count = "2"') +
                         'pref.namedPVNs1.name = "Whonix Whonix-LXQt-18.2.4.3"\n'
                         f'pref.namedPVNs1.pvnID = "{PVN}"\n')
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)

    def test_first_segment(self):
        self.write('.encoding = "UTF-8"\n')
        prefs.name_segment("Whonix X", PVN, self.file)
        self.assertEqual(self.file.read_text(), '.encoding = "UTF-8"\npref.namedPVNs.count = "1"\n'
                         'pref.namedPVNs0.name = "Whonix X"\n' f'pref.namedPVNs0.pvnID = "{PVN}"\n')

    def test_creates_the_file(self):
        prefs.name_segment("Whonix X", PVN, self.file)
        self.assertEqual(self.file.read_text(), '.encoding = "UTF-8"\npref.namedPVNs.count = "1"\n'
                         'pref.namedPVNs0.name = "Whonix X"\n' f'pref.namedPVNs0.pvnID = "{PVN}"\n')
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)

    def test_converting_again_moves_the_name_to_the_new_segment(self):
        self.write(EXISTING)
        prefs.name_segment("Whonix X", PVN, self.file)
        prefs.name_segment("Whonix X", OTHER.replace("52 1c", "52 99"), self.file)
        text = self.file.read_text()
        self.assertIn('pref.namedPVNs.count = "2"', text)
        self.assertEqual(text.count("Whonix X"), 1)
        self.assertIn('pref.namedPVNs1.pvnID = "52 99', text)
        self.assertNotIn(PVN, text)

    def test_special_characters_are_escaped(self):
        self.write('.encoding = "UTF-8"\n')
        prefs.name_segment('Whonix a"b|c#d', PVN, self.file)
        self.assertIn('pref.namedPVNs0.name = "Whonix a|22b|7Cc|23d"', self.file.read_text())


class VMwareOpenTest(unittest.TestCase):
    def test_finds_the_vmware_window_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            for pid, comm in (("10", "bash"), ("11", "vmware-tray"), ("self", "python3")):
                (proc / pid).mkdir()
                (proc / pid / "comm").write_text(comm + "\n")
            self.assertFalse(prefs.vmware_is_open(proc))
            (proc / "12").mkdir()
            (proc / "12" / "comm").write_text("vmware\n")
            self.assertTrue(prefs.vmware_is_open(proc))
            os.chmod(proc / "12" / "comm", 0)  # unreadable entries are skipped
            self.assertFalse(prefs.vmware_is_open(proc)) if os.geteuid() else None


if __name__ == "__main__":
    unittest.main()
