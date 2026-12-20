"""The command line."""

import contextlib
import io
import unittest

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


if __name__ == "__main__":
    unittest.main()
