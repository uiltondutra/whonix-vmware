"""The command line."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from whonix_vmware import cli


class RemovedOptionsTest(unittest.TestCase):
    """Options that could weaken checking or isolation no longer exist."""

    def test_rejected(self):
        for extra in (["--no-verify"], ["--internal-vmnet", "vmnet9"], ["--lan-segment", "Shared"]):
            with self.subTest(extra=extra), self.assertRaises(SystemExit), \
                    contextlib.redirect_stderr(io.StringIO()):
                cli.build_parser().parse_args(["x.ova", *extra])


class DesktopIntegrationHelpTest(unittest.TestCase):
    def test_help_matches_the_wayland_limit(self):
        text = " ".join(cli.build_parser().format_help().split())
        self.assertIn("screen resizing", text)
        self.assertIn("copy and paste does not work", text)
        self.assertNotIn("allow clipboard", text)


class WorkstationMemoryTest(unittest.TestCase):
    def test_default_is_3_gb(self):
        self.assertEqual(cli.build_parser().parse_args(["x.ova"]).workstation_memory, 3072)

    def test_invalid_amounts_refused(self):
        # VMware needs a multiple of 4 MiB; less than 1 GiB is too little for the Workstation.
        for value in ("1000", "4097", "0", "-4096", "4GB"):
            with self.subTest(value=value), self.assertRaises(SystemExit), \
                    contextlib.redirect_stderr(io.StringIO()):
                cli.build_parser().parse_args(["x.ova", "--workstation-memory", value])


class DefaultOutputTest(unittest.TestCase):
    """Without -o, the VMs go into VMware Workstation's default VM folder."""

    def output_for(self, preferences: str | None) -> tuple[Path, Path]:
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        if preferences is not None:
            (home / ".vmware").mkdir()
            (home / ".vmware" / "preferences").write_text(preferences)
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            return cli.default_output(), home

    def test_folder_from_vmware_preferences(self):
        out, _ = self.output_for('.encoding = "UTF-8"\nprefvmx.defaultVMPath = "/srv/My VMs"\n'
                                 'pref.keyboardAndMouse.vmHotKey.enabled = "FALSE"\n')
        self.assertEqual(out, Path("/srv/My VMs"))

    def test_vmware_escapes_decoded(self):
        out, _ = self.output_for('prefvmx.defaultVMPath = "/srv/a|23b|7Cc"\n')  # VMware writes # and | as |XX
        self.assertEqual(out, Path("/srv/a#b|c"))

    def test_vmware_default_without_setting(self):
        for prefs in (None, 'pref.exchangeDragnDrop = "FALSE"\n', 'prefvmx.defaultVMPath = ""\n',
                      'prefvmx.defaultVMPath = "relative/path"\n'):
            with self.subTest(prefs=prefs):
                out, home = self.output_for(prefs)
                self.assertEqual(out, home / "vmware")

    def test_output_option_still_wins(self):
        self.assertIsNone(cli.build_parser().parse_args(["x.ova"]).output)
        self.assertEqual(cli.build_parser().parse_args(["x.ova", "-o", "out"]).output, Path("out"))


if __name__ == "__main__":
    unittest.main()
