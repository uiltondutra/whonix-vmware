"""The Gateway's address on VMware NAT."""

import subprocess
import sys
import unittest
from pathlib import Path

from helpers import DHCPD_CONF, INTERFACES, NAT_CONF

from whonix_vmware import cli, common, guestnet

ROOT = str(Path(__file__).resolve().parent.parent)


class GuestNetworkTest(unittest.TestCase):
    def test_nat_plan_from_vmware_config(self):
        plan = guestnet.nat_plan(NAT_CONF, DHCPD_CONF)
        self.assertEqual(plan, ("192.168.223.15", "255.255.255.0", "192.168.223.2"))

    def test_nat_plan_fails_when_dhcp_pool_leaves_no_address(self):
        with self.assertRaises(common.ConversionError):
            guestnet.nat_plan(NAT_CONF, DHCPD_CONF.replace("192.168.223.128", "192.168.223.10"))

    def test_nat_plan_skips_dhcp_pool(self):
        plan = guestnet.nat_plan(NAT_CONF, DHCPD_CONF.replace("192.168.223.128", "192.168.223.10")
                            .replace("192.168.223.254", "192.168.223.20"))
        self.assertEqual(plan[0], "192.168.223.21")

    def test_nat_plan_drops_previous_address_now_in_dhcp_pool(self):
        plan = guestnet.nat_plan(NAT_CONF, DHCPD_CONF, prefer="192.168.223.200")
        self.assertEqual(plan[0], "192.168.223.15")

    def test_nat_plan_skips_reserved_address(self):
        reserved = DHCPD_CONF + "host other {\n\tfixed-address 192.168.223.15;\n}\n"
        self.assertEqual(guestnet.nat_plan(NAT_CONF, reserved)[0], "192.168.223.16")

    def test_nat_plan_skips_addresses_of_other_gateways(self):
        plan = guestnet.nat_plan(NAT_CONF, DHCPD_CONF, avoid={"192.168.223.15", "192.168.223.16"})
        self.assertEqual(plan[0], "192.168.223.17")

    def test_nat_plan_does_not_list_the_whole_subnet(self):
        """A huge NAT network must not be enumerated before the first free address."""
        code = (f"import resource, sys; sys.path.insert(0, {ROOT!r}); "
                "resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30)); from whonix_vmware import guestnet as w; "
                "print(w.nat_plan('ip = 10.0.0.2\\nnetmask = 128.0.0.0\\n')[0])")
        res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr[-300:])
        self.assertEqual(res.stdout.strip(), "0.0.0.15")

    def test_nat_plan_refuses_ipv6(self):
        code = (f"import resource, sys; sys.path.insert(0, {ROOT!r}); "
                "resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))\n"
                "from whonix_vmware import common, guestnet as w\n"
                "try:\n    w.nat_plan('ip = fd00::2\\nnetmask = 64\\n')\n"
                "except common.ConversionError:\n    print('refused')")
        res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.stdout.strip(), "refused", res.stderr[-300:])

    def test_nat_plan_prefers_previous_address(self):
        plan = guestnet.nat_plan(NAT_CONF, DHCPD_CONF, prefer="192.168.223.40")
        self.assertEqual(plan[0], "192.168.223.40")

    def test_rewrites_only_eth0_static_stanza(self):
        out = guestnet.patch_interfaces(INTERFACES, 0, ("192.168.223.15", "255.255.255.0", "192.168.223.2"))
        self.assertIn("        address 192.168.223.15\n", out)
        self.assertIn("        gateway 192.168.223.2\n", out)
        self.assertIn("address 10.152.152.10", out)  # internal NIC untouched
        self.assertNotIn("10.0.2.", out)
        self.assertEqual(out.count("\n"), INTERFACES.count("\n"))

    def test_leaves_unknown_config_alone(self):
        custom = INTERFACES.replace("10.0.2.15", "172.16.0.5")
        self.assertIsNone(guestnet.patch_interfaces(custom, 0, ("192.168.223.15", "255.255.255.0", "192.168.223.2")))
        plan = ("192.168.223.15", "255.255.255.0", "192.168.223.2")
        self.assertIsNone(guestnet.patch_interfaces(INTERFACES, 3, plan))


class GatewayAddressTest(unittest.TestCase):
    def test_explicit_gateway_address(self):
        args = cli.build_parser().parse_args(["x.ova", "--gateway-address", "192.168.1.50/24",
                                              "--gateway-router", "192.168.1.1"])
        self.assertEqual(cli.plan_from_args(args), ("192.168.1.50", "255.255.255.0", "192.168.1.1"))

    def test_router_must_be_on_the_subnet(self):
        args = cli.build_parser().parse_args(["x.ova", "--gateway-address", "192.168.1.50/24",
                                              "--gateway-router", "10.0.0.1"])
        with self.assertRaises(common.ConversionError):
            cli.plan_from_args(args)


if __name__ == "__main__":
    unittest.main()
