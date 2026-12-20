"""Both guest checks on real (tiny) disk images, and guest path resolution."""

import tempfile
import unittest
from pathlib import Path

from helpers import Link, guest_files, make_gpt_ext4_raw

from whonix_vmware import common, convert, guestfs


class GuestCheckTest(unittest.TestCase):
    """The Gateway and Workstation checks on real ext4 disks: each change to
    a working guest must be refused, naming the file and line responsible."""

    def problems(self, role, changes):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            img = make_gpt_ext4_raw(tmp / "disk.raw", guest_files(role, changes), tmp)
            return convert.GUEST_CHECKS[role][0](img, tmp)

    def check_cases(self, role, cases):
        for name, (changes, expected) in cases.items():
            with self.subTest(name):
                found = "; ".join(self.problems(role, changes))
                self.assertIn(expected, found)

    def test_working_guests_pass(self):
        # Whonix includes a file it only generates at boot (from the .base file).
        generated = "%include /usr/share/tor/tor-service-defaults-torrc.anondist\n"
        self.assertEqual(self.problems("gateway", {"etc/torrc.d/70_ws_gw_dynamic.conf": generated}), [])
        self.assertEqual(self.problems("workstation", {}), [])

    def test_linked_dropin_through_relative_linked_parent(self):
        # /opt/current is /opt/versions/v1, so "/opt/current/.." is /opt/versions.
        found = "; ".join(self.problems("gateway", {
            "etc/systemd/system/service.d": Link("../../../opt/current/../dropins"),
            "opt/current": Link("versions/v1"),
            "opt/versions/v1/.keep": "",
            "opt/dropins/50-note.conf": "[Service]\n# Local settings\n",
            "opt/versions/dropins/50-note.conf": "[Service]\nExecStart=\nExecStart=/usr/bin/tor --ORPort 9001\n",
        }))
        self.assertIn("service.d/50-note.conf: ExecStart=/usr/bin/tor --ORPort 9001", found)

    def test_guest_real_path(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            img = make_gpt_ext4_raw(tmp / "disk.raw", {
                "opt/current": Link("versions/v1"), "opt/versions/v1/f": "", "opt/file": "",
                "opt/loop": Link("loop"), "opt/abs": Link("/opt/current/../v1/f"),
                "opt/filedir": Link("file/"), "opt/dirlink": Link("versions/")}, tmp)
            for path, real in {"/opt/current/f": "/opt/versions/v1/f", "/opt/current/../v1/f": "/opt/versions/v1/f",
                               "/opt/abs": "/opt/versions/v1/f", "/opt/./versions/../file": "/opt/file",
                               "/../opt/file": "/opt/file", "/opt/file/x": None, "/opt/missing": None,
                               # A trailing slash needs a folder, in the path or a link's target.
                               "/opt/file/": None, "/opt/current/f/": None, "/opt/filedir": None,
                               "/opt/current/": "/opt/versions/v1", "/opt/dirlink": "/opt/versions",
                               "/opt/": "/opt"}.items():
                with self.subTest(path):
                    self.assertEqual(guestfs.guest_real_path(img, path), real)
            with self.assertRaisesRegex(common.ConversionError, "too many symlinks"):
                guestfs.guest_real_path(img, "/opt/loop")

    def test_gateway_refusals(self):
        unit = "[Service]\nExecStart=\nExecStart=/usr/bin/tor "
        dropin = "etc/systemd/system/tor@default.service.d/50_x.conf"
        self.check_cases("gateway", {
            "relay": ({"usr/local/etc/torrc.d/50_user.conf": "ORPort 9001\n"}, "50_user.conf: ORPort 9001"),
            "exit": ({"etc/torrc.d/70_exit.conf": "ORPort 443\nExitRelay 1\n"}, "70_exit.conf: ExitRelay 1"),
            "included file": ({"etc/tor/torrc": "%include /etc/torrc.d/*.conf\n%include /opt/relay.conf\n",
                               "opt/relay.conf": "BridgeRelay 1\n"}, "/opt/relay.conf: BridgeRelay 1"),
            "defaults file": ({"usr/share/tor/tor-service-defaults-torrc": "SocksPort 9050\nORPort 9001\n"},
                              "tor-service-defaults-torrc: ORPort 9001"),
            "torrc symlink target": ({"etc/tor/torrc.anondist": "%include /etc/torrc.d/*.conf\nORPort 9001\n"},
                                     "/etc/tor/torrc: ORPort 9001"),
            "wildcard folder in include": ({"etc/tor/torrc": "%include /etc/torrc.d/*.conf\n%include /opt/*/r.conf\n",
                                            "opt/v1/r.conf": "ORPort 9001\n"}, "/opt/v1/r.conf: ORPort 9001"),
            "include matches a folder": ({"etc/tor/torrc": "%include /etc/torrc.d/*.conf\n%include /opt/t*\n",
                                          "opt/tor.d/r": "ExitRelay 1\n"}, "/opt/tor.d/r: ExitRelay 1"),
            "include through a linked folder": ({"etc/tor/torrc": "%include /etc/torrc.d/*.conf\n%include /opt/l/*\n",
                                                 "opt/l": Link("/srv/t"), "srv/t/r": "ORPort 9001\n"},
                                                "/srv/t/r: ORPort 9001"),
            "escaped include": ({"etc/tor/torrc": "%include /etc/torrc.d/*.conf\n%include /opt/a\\*\n"},
                                "%include /opt/a\\* (in /etc/tor/torrc) cannot be checked offline"),
            "relative include": ({"etc/tor/torrc": "%include /etc/torrc.d/*.conf\n%include relay.conf\n"},
                                 "%include relay.conf (in /etc/tor/torrc) cannot be checked offline"),
            "absolute symlink": ({"etc/tor/torrc": Link("/opt/torrc"), "opt/torrc": "ExitRelay 1\n"},
                                 "/etc/tor/torrc: ExitRelay 1"),
            "symlinked conf": ({"etc/torrc.d/70_x.conf": Link("/opt/x"), "opt/x": "ORPort 9001\n"},
                               "/etc/torrc.d/70_x.conf: ORPort 9001"),
            "dangling torrc": ({"etc/tor/torrc": Link("missing")}, "no Tor configuration"),
            "no torrc": ({"etc/tor/torrc": None}, "no Tor configuration"),
            "relay option in service": ({dropin: unit + "--ORPort 9001\n"},
                                        "50_x.conf: ExecStart=/usr/bin/tor --ORPort 9001"),
            "file named by service": ({dropin: unit + "-f /opt/r\n",
                                       "opt/r": "ORPort\t9001\n"}, "/opt/r: ORPort"),
            "missing file named by service": ({dropin: unit + "-f /run/generated\n"},
                                              "/run/generated, which is missing"),
            "drop-in for every service": ({"etc/systemd/system/service.d/50_x.conf": unit + "--ORPort 9001\n"},
                                          "service.d/50_x.conf: ExecStart=/usr/bin/tor --ORPort 9001"),
            "template drop-in names a file": ({"etc/systemd/system/tor@.service.d/50_x.conf": unit + "-f /opt/r\n",
                                               "opt/r": "ORPort 9001\n"}, "/opt/r: ORPort 9001"),
            "persistent control drop-in": ({"etc/systemd/system.control/tor@default.service.d/50-x.conf":
                                            unit + "--ORPort 9001\n"}, "system.control/"),
            "linked drop-in folder": ({"etc/systemd/system/tor@default.service.d": Link("/opt/dropins"),
                                       "opt/dropins/50_x.conf": unit + "--ORPort 9001\n"},
                                      "tor@default.service.d/50_x.conf: ExecStart=/usr/bin/tor --ORPort 9001"),
            "relative linked drop-in folder": ({"etc/systemd/system/service.d": Link("../../../opt/d"),
                                                "opt/d/50_x.conf": unit + "--ORPort 9001\n"},
                                               "service.d/50_x.conf: ExecStart=/usr/bin/tor --ORPort 9001"),
            "linked drop-in names a file": ({"etc/systemd/system/tor@default.service.d": Link("/opt/dropins"),
                                             "opt/dropins/50_x.conf": unit + "-f /opt/r\n",
                                             "opt/r": "ExitRelay 1\n"}, "/opt/r: ExitRelay 1"),
            # Linux resolves /opt/a/link before "..": the link leads to /srv/x/d, not /opt/a/d.
            "link through a linked folder": ({"etc/systemd/system/tor@default.service.d": Link("/opt/a/link/../d"),
                                              "opt/a/link": Link("/srv/x/y"), "srv/x/y/keep": "",
                                              "opt/a/d/50_x.conf": "[Service]\n",
                                              "srv/x/d/50_x.conf": unit + "--ORPort 9001\n"},
                                             "tor@default.service.d/50_x.conf: ExecStart=/usr/bin/tor --ORPort 9001"),
            "relative link through a linked folder": ({"etc/systemd/system/relay.service": Link("../../../opt/l/../r"),
                                                       "opt/l": Link("/srv/x/y"), "srv/x/y/keep": "",
                                                       "srv/x/r": unit + "--ORPort 9001\n"},
                                                      "relay.service: ExecStart=/usr/bin/tor --ORPort 9001"),
            "unit linked from outside": ({"etc/systemd/system/relay.service": Link("../../../opt/relay.service"),
                                          "opt/relay.service": unit + "--ORPort 9001\n"},
                                         "relay.service: ExecStart=/usr/bin/tor --ORPort 9001"),
            "linked wants folder": ({"etc/systemd/system/multi-user.target.wants": Link("/opt/w"),
                                     "opt/w/relay.service": unit + "--ORPort 9001\n"},
                                    "relay.service: ExecStart=/usr/bin/tor --ORPort 9001"),
            "tor in another service": ({"etc/systemd/system/relay.service": unit + "--ORPort 9001\n"},
                                       "relay.service: ExecStart=/usr/bin/tor --ORPort 9001"),
            "linked service folder": ({"usr/local/lib/systemd/system": Link("/opt/units"),
                                       "opt/units/relay.service": unit + "--ORPort 9001\n"},
                                      "/usr/local/lib/systemd/system is a link"),
            "extra instance": ({"etc/tor/instances/relay/torrc": "SocksPort 0\n"}, "extra Tor instances"),
            "open firewall": ({"etc/whonix_firewall.d/50_user.conf": "GATEWAY_ALLOW_INCOMING_OR_PORT=1\n"},
                              "50_user.conf: GATEWAY_ALLOW_INCOMING_OR_PORT=1"),
            "no firewall settings": ({"etc/whonix_firewall.d/30_whonix_gateway_default.conf": None},
                                     "no Whonix firewall settings"),
        })

    def test_workstation_refusals(self):
        ifaces = "etc/network/interfaces.d/30_non-qubes-whonix"
        self.check_cases("workstation", {
            "dhcp": ({ifaces: "auto lo\niface lo inet loopback\nauto eth0\niface eth0 inet dhcp\n"},
                     "iface eth0 inet dhcp"),
            "dhcp in the main file": ({"etc/network/interfaces": "source /etc/network/interfaces.d/*\n"
                                                                "iface eth1 inet dhcp\n"}, "iface eth1 inet dhcp"),
            "no network settings": ({ifaces: None}, "no fixed IPv4 address for eth0"),
            "dhcp client": ({"usr/sbin/dhclient": "#!/bin/sh\n"}, "/usr/sbin/dhclient is installed"),
            "networkd": ({"etc/systemd/system/multi-user.target.wants/systemd-networkd.service": "[Unit]\n"},
                         "systemd-networkd is enabled"),
            "NetworkManager": ({"etc/NetworkManager/NetworkManager.conf": "[main]\n"}, "/etc/NetworkManager exists"),
            "relative source": ({"etc/network/interfaces": "source interfaces.d/*\n",
                                 "etc/network/interfaces.d/40_x": "iface eth0 inet dhcp\n"}, "iface eth0 inet dhcp"),
            "continued source": ({"etc/network/interfaces": "source /etc/network/interfaces.d/* \\\n"
                                                            "  /etc/network/more\n",
                                  "etc/network/more": "iface eth0 inet dhcp\n"}, "iface eth0 inet dhcp"),
            # Linux resolves /etc/network/l before "..": these lead to /srv/a/more.
            "source through a linked folder": ({"etc/network/interfaces": "source /etc/network/interfaces.d/*\n"
                                                                          "source /etc/network/l/../more\n",
                                                "etc/network/l": Link("/srv/a/b"), "srv/a/b/keep": "",
                                                "srv/a/more": "iface eth0 inet dhcp\n"}, "iface eth0 inet dhcp"),
            "relative wildcard source through a linked folder": ({"etc/network/interfaces":
                                                                  "source /etc/network/interfaces.d/*\n"
                                                                  "source l/../mo*\n",
                                                                  "etc/network/l": Link("../../srv/a/b"),
                                                                  "srv/a/b/keep": "",
                                                                  "srv/a/more": "iface eth0 inet dhcp\n"},
                                                                 "iface eth0 inet dhcp"),
            "wildcard folder": ({"etc/network/interfaces": "source /etc/net*/interfaces.d/*\n",
                                 "etc/network/interfaces.d/40_x": "iface eth0 inet dhcp\n"}, "iface eth0 inet dhcp"),
            "relative source-directory": ({"etc/network/interfaces": "source /etc/network/interfaces.d/*\n"
                                                                     "source-directory extra\n",
                                           "etc/network/extra/a-b_1": "iface eth0 inet dhcp\n"},
                                          "iface eth0 inet dhcp"),
            "unresolvable source": ({"etc/network/interfaces": "source /etc/network/interfaces.d/*\n"
                                                              "source $HOME/x\n"}, "cannot be resolved"),
            "missing source": ({"etc/network/interfaces": "source /etc/network/interfaces.d/*\n"
                                                         "source /etc/network/missing\n"}, "cannot be resolved"),
            "router advertisements": ({"usr/lib/sysctl.d/990-security-misc.conf": None},
                                      "router advertisements are not turned off for eth0"),
        })


if __name__ == "__main__":
    unittest.main()
