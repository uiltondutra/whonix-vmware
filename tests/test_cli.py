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


if __name__ == "__main__":
    unittest.main()
