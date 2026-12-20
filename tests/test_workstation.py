"""The Workstation check's readers: ifupdown stanzas and IPv6 sysctl settings."""

import unittest

from helpers import WS_INTERFACES

from whonix_vmware import workstation


class WorkstationNetworkTest(unittest.TestCase):
    """The Workstation must have fixed addresses with the Gateway as its only
    route, so a wrongly attached adapter cannot get it onto the internet."""

    def interfaces(self, text):
        return workstation.interfaces_problems({"/etc/network/interfaces.d/x": text})

    def test_whonix_setup_accepted(self):
        self.assertEqual(self.interfaces(WS_INTERFACES), [])

    def test_dhcp_and_autoconfiguration_refused(self):
        for stanza in ("iface eth0 inet dhcp", "iface eth0 inet6 auto", "iface eth0 inet6 dhcp",
                       "iface eth1 inet bootp", "iface eth0 inet ipv4ll", "iface eth0 inet manual"):
            with self.subTest(stanza=stanza):
                self.assertTrue(self.interfaces(WS_INTERFACES + stanza + "\n"))

    def test_other_routes_refused(self):
        self.assertTrue(self.interfaces(WS_INTERFACES.replace("gateway 10.152.152.10", "gateway 192.168.1.1")))
        self.assertTrue(self.interfaces(WS_INTERFACES.replace("gateway fd19:c33d:88bc::10",
                                                              "gateway fe80::1")))
        self.assertTrue(self.interfaces(WS_INTERFACES.replace("address 10.152.152.11", "address 192.168.1.20")))

    def test_hook_commands_refused(self):
        for line in ("up ip route add default via 192.168.1.1", "post-up dhclient eth0", "pre-up true"):
            with self.subTest(line=line):
                gw = "       gateway 10.152.152.10\n"
                self.assertTrue(self.interfaces(WS_INTERFACES.replace(gw, f"{gw}       {line}\n")))

    def test_router_advertisements_option_refused(self):
        self.assertTrue(self.interfaces(WS_INTERFACES.replace("netmask 96", "netmask 96\n       accept_ra 2")))

    def test_incomplete_or_wrong_stanza_refused(self):
        bad = {
            "no gateway": WS_INTERFACES.replace("       gateway 10.152.152.10\n", ""),
            "no address": WS_INTERFACES.replace("       address 10.152.152.11\n", ""),
            "wider prefix": WS_INTERFACES.replace("netmask 255.255.192.0", "netmask 255.0.0.0"),
            "wider prefix in address": WS_INTERFACES.replace("address 10.152.152.11\n       netmask 255.255.192.0",
                                                             "address 10.152.152.11/8"),
            "IPv6 without gateway": WS_INTERFACES.replace("       gateway fd19:c33d:88bc::10\n", ""),
            "IPv6 wider prefix": WS_INTERFACES.replace("netmask 96", "netmask 64"),
            "second stanza": WS_INTERFACES + "iface eth0 inet static\n       address 10.152.152.12\n",
            "other interface": WS_INTERFACES + "iface eth1 inet static\n       address 10.152.152.12\n",
            "unknown option": WS_INTERFACES.replace("netmask 96", "netmask 96\n       pointopoint fd19::1"),
        }
        for name, text in bad.items():
            with self.subTest(name):
                self.assertTrue(self.interfaces(text))

    def test_end_of_line_comment_refused(self):
        # ifupdown has no end-of-line comments: the rest is part of the value
        self.assertTrue(self.interfaces(WS_INTERFACES.replace("address 10.152.152.11",
                                                              "address 10.152.152.11 # fixed")))

    def test_prefix_in_address_accepted(self):
        self.assertEqual(self.interfaces(WS_INTERFACES.replace(
            "address 10.152.152.11\n       netmask 255.255.192.0", "address 10.152.152.11/18")), [])

    def test_missing_static_eth0_refused(self):
        self.assertTrue(self.interfaces("auto lo\niface lo inet loopback\n"))

    def test_effective_ipv6_settings(self):
        base = {"/usr/lib/sysctl.d/990-security-misc.conf": "net.ipv6.conf.*.accept_ra=0\n"}
        cases = {
            # eth0 excluded from the wildcard: it keeps the kernel's default (on)
            "excluded": ({**base, "/etc/sysctl.d/50-x.conf": "-net.ipv6.conf.eth0.accept_ra\n"}, False),
            # a file in /etc with the same name replaces the one in /usr/lib
            "masked": ({**base, "/etc/sysctl.d/990-security-misc.conf": "# nothing\n"}, False),
            # a later file turns it back on
            "later": ({**base, "/etc/sysctl.d/995-x.conf": "net.ipv6.conf.eth0.accept_ra = 1\n"}, False),
            # an explicit key is never set by a wildcard, whatever the file order
            "earlier explicit": ({**base, "/etc/sysctl.d/10-x.conf": "net.ipv6.conf.eth0.accept_ra=1\n"}, False),
            "explicit off": ({**base, "/etc/sysctl.d/10-x.conf": "net.ipv6.conf.eth0.accept_ra=0\n"}, True),
            # the lexicographically latest file wins between explicit settings
            "explicit order": ({**base, "/usr/lib/sysctl.d/10-a.conf": "net.ipv6.conf.eth0.accept_ra=1\n",
                                "/etc/sysctl.d/20-b.conf": "net.ipv6.conf.eth0.accept_ra=0\n"}, True),
        }
        for name, (files, ok) in cases.items():
            with self.subTest(name):
                self.assertEqual(workstation.ipv6_autoconf_problems(files) == [], ok)

    def test_ipv6_autoconf_settings(self):
        ok = {"/usr/lib/sysctl.d/990-security-misc.conf": "net.ipv6.conf.*.accept_ra=0\n"}
        self.assertEqual(workstation.ipv6_autoconf_problems(ok), [])
        self.assertTrue(workstation.ipv6_autoconf_problems({}))  # nothing turns router advertisements off
        for line in ("net.ipv6.conf.all.accept_ra = 1", "net.ipv6.conf.eth0.accept_ra=2",
                     "net.ipv6.conf.default.accept_ra=1"):
            with self.subTest(line=line):
                # applied after the wildcard file, so it wins
                self.assertTrue(workstation.ipv6_autoconf_problems({**ok, "/etc/sysctl.d/995-x.conf": line + "\n"}))


if __name__ == "__main__":
    unittest.main()
