"""The automated isolation check: the host side (adapters, capture,
verdict) and the script that runs inside the Workstation."""

import importlib.machinery
import importlib.util
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import helpers  # noqa: F401  (keeps the tests away from the real home folder)

from whonix_vmware import isolation

PROBES_SOURCE = Path(__file__).resolve().parent.parent / "vm-scripts" / "whonix-vmware-isolation-probes"


def load_probes():
    loader = importlib.machinery.SourceFileLoader("isolation_probes", str(PROBES_SOURCE))
    spec = importlib.util.spec_from_loader("isolation_probes", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


PVN = "52 3e d1 5d 0f 10 54 7d-a2 16 78 39 29 ea ff e7"
GATEWAY = {"displayName": "Whonix-Gateway-LXQt", "ethernet0.present": "TRUE", "ethernet0.connectionType": "nat",
           "ethernet1.present": "TRUE", "ethernet1.connectionType": "pvn", "ethernet1.pvnID": PVN}
WORKSTATION = {"displayName": "Whonix-Workstation-LXQt", "ethernet0.present": "TRUE",
               "ethernet0.connectionType": "pvn", "ethernet0.pvnID": PVN}


class AdapterCheckTest(unittest.TestCase):
    def test_whonix_layout_passes(self):
        self.assertEqual(isolation.adapter_problems(GATEWAY, WORKSTATION), [])

    def test_workstation_with_its_own_way_out(self):
        for kind in ("nat", "bridged", "hostonly", "custom"):
            with self.subTest(kind=kind):
                ws = {**WORKSTATION, "ethernet0.connectionType": kind}
                self.assertTrue(isolation.adapter_problems(GATEWAY, ws))

    def test_second_workstation_adapter(self):
        ws = {**WORKSTATION, "ethernet1.present": "TRUE", "ethernet1.connectionType": "pvn", "ethernet1.pvnID": PVN}
        self.assertTrue(isolation.adapter_problems(GATEWAY, ws))

    def test_different_segments(self):
        ws = {**WORKSTATION, "ethernet0.pvnID": PVN.replace("52 3e", "52 3f")}
        self.assertTrue(isolation.adapter_problems(GATEWAY, ws))

    def test_gateway_layout(self):
        for gw in ({**GATEWAY, "ethernet0.connectionType": "bridged"},
                   {**GATEWAY, "ethernet1.connectionType": "nat"},
                   {**GATEWAY, "ethernet2.present": "TRUE", "ethernet2.connectionType": "hostonly"}):
            with self.subTest(gw=gw):
                self.assertTrue(isolation.adapter_problems(gw, WORKSTATION))

    def test_absent_adapters_ignored(self):
        ws = {**WORKSTATION, "ethernet1.present": "FALSE", "ethernet1.connectionType": "nat"}
        self.assertEqual(isolation.adapter_problems(GATEWAY, ws), [])


class VmxFileTest(unittest.TestCase):
    def test_read_and_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            vmx = Path(tmp) / "test.vmx"
            vmx.write_text('.encoding = "UTF-8"\nethernet0.present = "TRUE"\nethernet0.connectionType = "nat"\n'
                           'displayName = "Debian Live"\n')
            self.assertEqual(isolation.read_vmx(vmx)["ethernet0.connectionType"], "nat")
            isolation.set_vmx_value(vmx, "ethernet0.connectionType", "bridged")
            self.assertEqual(vmx.read_text(), '.encoding = "UTF-8"\nethernet0.present = "TRUE"\n'
                             'ethernet0.connectionType = "bridged"\ndisplayName = "Debian Live"\n')
            isolation.set_vmx_value(vmx, "ethernet0.bsdName", "en0")
            self.assertEqual(isolation.read_vmx(vmx)["ethernet0.bsdName"], "en0")

    def test_find_whonix_vms(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            for name, settings in (("Whonix-Gateway-LXQt", GATEWAY), ("Whonix-Workstation-LXQt", WORKSTATION)):
                (bundle / name).mkdir()
                (bundle / name / f"{name}.vmx").write_text(
                    "".join(f'{k} = "{v}"\n' for k, v in settings.items()))
            gw, ws = isolation.find_vms(bundle)
            self.assertEqual(gw.name, "Whonix-Gateway-LXQt.vmx")
            self.assertEqual(ws.name, "Whonix-Workstation-LXQt.vmx")


class DefaultBundleTest(unittest.TestCase):
    def make_pair(self, root: Path, name: str) -> Path:
        (root / name).mkdir(parents=True)
        (root / name / "whonix-vmware.json").write_text("{}\n")
        return root / name

    def test_the_only_converted_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Windows 11").mkdir()  # not a converted pair
            pair = self.make_pair(root, "Whonix-LXQt-18.2.4.3")
            self.assertEqual(isolation.default_bundle(root), pair)

    def test_none_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(isolation.CheckError, "no converted Whonix VMs"):
                isolation.default_bundle(Path(tmp))
            with self.assertRaisesRegex(isolation.CheckError, "no converted Whonix VMs"):
                isolation.default_bundle(Path(tmp) / "missing")

    def test_several_must_be_chosen(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_pair(root, "Whonix-LXQt-18.2.4.3")
            self.make_pair(root, "Whonix-LXQt-18.3.0.1")
            with self.assertRaises(isolation.CheckError) as e:
                isolation.default_bundle(root)
            self.assertIn("Whonix-LXQt-18.2.4.3", str(e.exception))
            self.assertIn("Whonix-LXQt-18.3.0.1", str(e.exception))

    def test_folder_is_optional(self):
        with mock.patch.object(isolation, "check", return_value=0) as check, \
                mock.patch.object(isolation, "default_bundle", return_value=Path("/vms/Whonix-X")):
            self.assertEqual(isolation.main([]), 0)
        self.assertEqual(check.call_args.args[0], Path("/vms/Whonix-X"))


class CaptureLineTest(unittest.TestCase):
    def test_probe_packets(self):
        cases = {
            "enp7s0 Out IP 192.168.1.5.51234 > 1.1.1.1.47123: Flags [S], seq 1, length 0": "ipv4",
            "IP 1.1.1.1.47123 > 192.168.1.5.51234: Flags [R.], seq 0, ack 2, length 0": "ipv4",
            "wlp2s0 Out IP6 2001:db8::5.40000 > 2606:4700:4700::1111.47123: Flags [S], length 0": "ipv6",
            "IP 192.168.1.5.40000 > 9.9.9.9.53: 4660+ A? w2v-leaktest-7f3a.example.com. (47)": "dns",
        }
        for line, kind in cases.items():
            with self.subTest(line=line):
                self.assertEqual(isolation.probe_kind(line), kind)

    def test_other_traffic_is_not_a_probe(self):
        for line in ("IP 192.168.1.5.40000 > 9.9.9.9.53: 1+ A? example.org. (29)",
                     "IP 192.168.1.5.443 > 1.1.1.1.443: Flags [S]",
                     "IP 192.168.1.5.40000 > 1.1.1.1.53: 2+ A? w2v-leaktest-7f3a.example.com. (47)",
                     "tcpdump: data link type LINUX_SLL2", ""):
            with self.subTest(line=line):
                self.assertIsNone(isolation.probe_kind(line))


class CaptureStartTest(unittest.TestCase):
    """tcpdump's start-up messages on stderr, as tcpdump 4.99 prints them."""

    def start(self, stderr: str) -> None:
        proc = mock.Mock(stdout=io.StringIO(""), stderr=io.StringIO(stderr))
        proc.wait.return_value = 1
        with mock.patch.object(isolation.subprocess, "Popen", return_value=proc), isolation.Capture([]):
            pass

    def test_link_type_line_before_listening(self):
        self.start("tcpdump: data link type LINUX_SLL2\n"
                   "listening on any, link-type LINUX_SLL2 (Linux cooked v2), snapshot length 262144 bytes\n")

    def test_failure_shows_every_message(self):
        with self.assertRaises(isolation.CheckError) as e:
            self.start("tcpdump: data link type LINUX_SLL2\n"
                       "tcpdump: any: You don't have permission to perform this capture on that device\n")
        self.assertIn("You don't have permission", str(e.exception))

    def test_failure_without_messages_shows_the_exit_code(self):
        with self.assertRaisesRegex(isolation.CheckError, "exit code 1"):
            self.start("")


class WatchForProbesTest(unittest.TestCase):
    """How long step 2 waits for the test VM's probes, on a fake clock."""

    def watch(self, sightings: dict[str, float], wait: int = 180) -> tuple[set[str], float, list[str]]:
        now = [0.0]
        printed: list[str] = []
        seen = isolation.watch_for_probes(
            lambda: {kind for kind, t in sightings.items() if t <= now[0]}, wait,
            clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s), report=printed.append)
        return seen, now[0], printed

    def test_stops_once_every_kind_is_seen(self):
        seen, ended, _ = self.watch({"ipv4": 20, "ipv6": 22, "dns": 25})
        self.assertEqual(seen, {"ipv4", "ipv6", "dns"})
        self.assertLess(ended, 30)

    def test_stops_when_nothing_new_comes_for_a_minute(self):
        # No IPv6 on this network: IPv4 and DNS arrive, IPv6 never does.
        seen, ended, _ = self.watch({"ipv4": 20, "dns": 25})
        self.assertEqual(seen, {"ipv4", "dns"})
        self.assertGreaterEqual(ended, 25 + 60)
        self.assertLess(ended, 25 + 60 + 10)

    def test_waits_the_full_time_while_nothing_is_seen(self):
        seen, ended, _ = self.watch({})
        self.assertEqual(seen, set())
        self.assertGreaterEqual(ended, 180)

    def test_a_late_kind_is_still_seen(self):
        seen, _, _ = self.watch({"ipv4": 20, "dns": 70, "ipv6": 120})
        self.assertEqual(seen, {"ipv4", "ipv6", "dns"})

    def test_reports_progress(self):
        _, _, printed = self.watch({"ipv4": 20, "dns": 25})
        self.assertTrue(any("IPv4" in line and "DNS" in line and "seconds left" in line for line in printed), printed)


class SudoTest(unittest.TestCase):
    def run_get_sudo(self, cached: bool) -> tuple[list[list[str]], str]:
        calls: list[list[str]] = []

        def run(cmd, **_):
            calls.append(cmd)
            return mock.Mock(returncode=0 if cached or cmd == ["sudo", "-v"] else 1)

        out = io.StringIO()
        with mock.patch.object(isolation.subprocess, "run", side_effect=run), mock.patch("sys.stdout", out):
            isolation.get_sudo()
        return calls, out.getvalue()

    def test_silent_when_sudo_remembers_the_password(self):
        calls, out = self.run_get_sudo(cached=True)
        self.assertEqual(calls, [["sudo", "-n", "-v"]])
        self.assertEqual(out, "")

    def test_says_why_when_sudo_will_ask(self):
        calls, out = self.run_get_sudo(cached=False)
        self.assertEqual(calls, [["sudo", "-n", "-v"], ["sudo", "-v"]])
        self.assertIn("administrator rights", out)


class TestVmCleanupTest(unittest.TestCase):
    def test_test_vm_is_removed_when_step_2_is_interrupted(self):
        vmx = Path("/vms/test/test.vmx")
        running = {vmx}
        stopped: list[str] = []

        def stop(path, wait=30):
            stopped.append(path)
            running.discard(path)

        with mock.patch.object(isolation, "running_vms", side_effect=lambda: set(running)), \
                mock.patch.object(isolation, "_stop", side_effect=stop), \
                mock.patch.object(isolation, "_start", side_effect=lambda *a: running.add(vmx)), \
                mock.patch.object(isolation, "set_vmx_value"), \
                mock.patch.object(isolation, "Capture"), \
                mock.patch("whonix_vmware.testvm.remove_test_vm") as remove, \
                mock.patch.object(isolation, "watch_for_probes", side_effect=KeyboardInterrupt), \
                mock.patch("sys.stdout", io.StringIO()), self.assertRaises(KeyboardInterrupt):
            isolation._check_capture_auto(vmx, [])
        self.assertNotIn(vmx, running)
        self.assertEqual(stopped[-1], vmx)
        remove.assert_called_once_with(vmx)

    def test_test_vm_is_kept_while_it_still_runs(self):
        vmx = Path("/vms/test/test.vmx")
        with mock.patch.object(isolation, "running_vms", return_value={vmx}), \
                mock.patch.object(isolation, "_stop", side_effect=isolation.CheckError("could not stop")), \
                mock.patch.object(isolation, "set_vmx_value"), mock.patch.object(isolation, "Capture"), \
                mock.patch("whonix_vmware.testvm.remove_test_vm") as remove, \
                mock.patch("sys.stdout", io.StringIO()), self.assertRaises(isolation.CheckError):
            isolation._check_capture_auto(vmx, [])
        remove.assert_not_called()


class GatewayShutdownTest(unittest.TestCase):
    def test_waits_for_you_to_shut_it_down(self):
        gw = Path("/vms/gw/gw.vmx")
        states = [{gw}, {gw}, {gw}, set()]
        out = io.StringIO()
        with mock.patch.object(isolation, "running_vms", side_effect=lambda: states.pop(0) if states else set()), \
                mock.patch.object(isolation, "_vmrun") as vmrun, mock.patch.object(isolation.time, "sleep"), \
                mock.patch("sys.stdout", out):
            isolation.wait_for_shutdown(gw, "the Gateway")
        vmrun.assert_not_called()  # without VMware Tools, VMware can't shut it down cleanly
        self.assertIn("Shut down the Gateway", out.getvalue())
        self.assertEqual(states, [])


class StopHintTest(unittest.TestCase):
    def test_vm_without_a_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            vmx = Path(tmp) / "test.vmx"
            vmx.write_text("")
            self.assertIn(f'vmrun -T ws stop "{vmx}" hard', isolation.stop_hint(vmx, Path(tmp) / "proc"))

    def test_vm_whose_folder_was_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "proc"
            gone = Path(tmp) / "deleted" / "old.vmx"
            for pid, vmx in (("2069869", gone), ("4242", Path("/vms/other.vmx"))):
                (proc / pid).mkdir(parents=True)
                (proc / pid / "cmdline").write_bytes(b"\0".join(
                    [b"/usr/lib/vmware/bin/vmware-vmx", b"-s", b"vmx.stdio.keep=TRUE", str(vmx).encode()]) + b"\0")
            hint = isolation.stop_hint(gone, proc)
            self.assertIn("deleted", hint)
            self.assertIn("kill 2069869", hint)


class VerdictTest(unittest.TestCase):
    PROVEN = {"ipv4": ["NAT", "Bridged"], "ipv6": [], "dns": ["NAT"]}

    def test_nothing_seen(self):
        self.assertEqual(isolation.verdict(self.PROVEN, [set(), set()], set()),
                         {"ipv4": "passed", "ipv6": "not proven", "dns": "passed"})

    def test_probe_seen_after_every_probe(self):
        self.assertEqual(isolation.verdict(self.PROVEN, [{"dns"}, {"dns"}], set())["dns"], "not isolated")

    def test_one_round_is_not_enough(self):
        self.assertEqual(isolation.verdict(self.PROVEN, [{"dns"}], set())["dns"], "inconclusive")

    def test_seen_once_only(self):
        self.assertEqual(isolation.verdict(self.PROVEN, [{"ipv4"}, set()], set())["ipv4"], "inconclusive")

    def test_seen_while_quiet(self):
        self.assertEqual(isolation.verdict(self.PROVEN, [{"ipv4"}, {"ipv4"}], {"ipv4"})["ipv4"], "inconclusive")
        self.assertEqual(isolation.verdict(self.PROVEN, [set(), set()], {"dns"})["dns"], "inconclusive")

    def test_without_test_vm(self):
        self.assertEqual(isolation.verdict({}, [set(), set()], set()),
                         {"ipv4": "not proven", "ipv6": "not proven", "dns": "not proven"})


class NoIpv6WayOutTest(unittest.TestCase):
    BOTH = {"ipv4": ["NAT", "Bridged"], "ipv6": [], "dns": ["NAT", "Bridged"]}

    def test_no_ipv6_route_and_both_ways_proven(self):
        self.assertEqual(isolation.verdict(self.BOTH, [set(), set()], set(), ipv6_route=False)["ipv6"], "no way out")

    def test_host_with_an_ipv6_route(self):
        self.assertEqual(isolation.verdict(self.BOTH, [set(), set()], set(), ipv6_route=True)["ipv6"], "not proven")

    def test_a_way_out_the_capture_was_not_shown_to_see(self):
        nat_only = {"ipv4": ["NAT"], "ipv6": [], "dns": ["NAT"]}
        self.assertEqual(isolation.verdict(nat_only, [set(), set()], set(), ipv6_route=False)["ipv6"], "not proven")

    def test_without_test_vm(self):
        self.assertEqual(isolation.verdict({}, [set(), set()], set(), ipv6_route=False)["ipv6"], "not proven")

    def test_a_leak_still_counts(self):
        self.assertEqual(isolation.verdict(self.BOTH, [{"ipv6"}, {"ipv6"}], set(), ipv6_route=False)["ipv6"],
                         "not isolated")

    def test_route_lookup(self):
        for code, has_route in ((0, True), (2, False)):
            with mock.patch.object(isolation.subprocess, "run", return_value=mock.Mock(returncode=code)) as run:
                self.assertEqual(isolation.host_ipv6_route(), has_route)
            self.assertEqual(run.call_args.args[0], ["ip", "-6", "route", "get", "2606:4700:4700::1111"])

    def test_report_passes_for_this_network(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            code = isolation.report({"ipv4": "passed", "ipv6": "no way out", "dns": "passed"}, self.BOTH)
        self.assertEqual(code, 0)
        self.assertIn("PASSED", out.getvalue())
        self.assertIn("no IPv6 way out", out.getvalue())
        self.assertIn("Run the check again", out.getvalue())

    def test_report_not_proven_names_the_reason(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            code = isolation.report({"ipv4": "passed", "ipv6": "not proven", "dns": "passed"}, self.BOTH)
        self.assertEqual(code, 1)
        self.assertIn("NOT FULLY PROVEN", out.getvalue())
        self.assertNotIn("Without the test VM", out.getvalue())


class ProbesScriptTest(unittest.TestCase):
    """vm-scripts/whonix-vmware-isolation-probes, run inside the Workstation."""

    V4 = [{"dst": "default", "gateway": "10.152.152.10", "dev": "eth0", "flags": []},
          {"dst": "10.152.128.0/18", "dev": "eth0", "protocol": "kernel", "scope": "link",
           "prefsrc": "10.152.152.11", "flags": []}]
    ADDR6 = [{"ifindex": 1, "ifname": "lo", "addr_info": []},
             {"ifindex": 2, "ifname": "eth0", "addr_info": [
                 {"family": "inet6", "local": "fd19:c33d:88bc::11", "prefixlen": 96, "scope": "global"}]}]
    V6 = [{"dst": "fd19:c33d:88bc::/96", "dev": "eth0", "protocol": "kernel", "metric": 256, "flags": []},
          {"dst": "fe80::/64", "dev": "eth0", "protocol": "kernel", "metric": 256, "flags": []},
          {"dst": "default", "gateway": "fd19:c33d:88bc::10", "dev": "eth0", "metric": 1024, "flags": []}]

    @classmethod
    def setUpClass(cls):
        cls.probes = load_probes()

    def test_is_copied_into_the_workstation(self):
        text = PROBES_SOURCE.read_text()
        self.assertTrue(text.startswith("#!/usr/bin/python3\n"))
        self.assertTrue(PROBES_SOURCE.stat().st_mode & 0o111)

    def test_whonix_routes_pass(self):
        self.assertEqual(self.probes.route_problems(self.V4, self.ADDR6, self.V6), [])

    def test_filtered_out_addresses_are_skipped(self):
        # Newer iproute2 (as in Whonix 18) leaves {} for each address the
        # scope filter dropped, here eth0's link-local address.
        addr6 = [{**i, "addr_info": [*i["addr_info"], {}]} for i in self.ADDR6]
        self.assertEqual(self.probes.route_problems(self.V4, addr6, self.V6), [])

    def test_extra_routes_or_addresses_fail(self):
        p = self.probes
        self.assertTrue(p.route_problems(self.V4 + [{"dst": "default", "gateway": "192.168.1.1", "dev": "eth1"}],
                                         self.ADDR6, self.V6))
        self.assertTrue(p.route_problems([{**self.V4[0], "gateway": "10.152.152.1"}, self.V4[1]], self.ADDR6, self.V6))
        self.assertTrue(p.route_problems(self.V4, self.ADDR6 + [{"ifname": "eth0", "addr_info": [
            {"family": "inet6", "local": "2001:db8::5", "prefixlen": 64, "scope": "global"}]}], self.V6))
        self.assertTrue(p.route_problems(self.V4, self.ADDR6, self.V6[:2]))
        self.assertTrue(p.route_problems(self.V4, self.ADDR6, self.V6 + [
            {"dst": "2001:db8::/64", "dev": "eth0", "flags": []}]))

    def test_tor_answer(self):
        self.assertTrue(self.probes.is_tor(json.dumps({"IsTor": True, "IP": "185.220.101.1"})))
        self.assertFalse(self.probes.is_tor(json.dumps({"IsTor": False, "IP": "203.0.113.5"})))
        self.assertFalse(self.probes.is_tor("<html>error</html>"))
        self.assertFalse(self.probes.is_tor(""))

    def test_dns_probe_is_the_documented_query(self):
        self.assertEqual(self.probes.DNS_QUERY,
                         b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x11w2v-leaktest-7f3a"
                         b"\x07example\x03com\x00\x00\x01\x00\x01")

    def test_test_vm_commands_send_the_same_probes(self):
        text = "\n".join(isolation.TEST_VM_PROBES)
        for target in ("/dev/tcp/1.1.1.1/47123", "/dev/tcp/2606:4700:4700::1111/47123", "/dev/udp/9.9.9.9/53"):
            self.assertIn(target, text)
        escaped = re.search(r'printf "(.*?)" >', text).group(1)
        sent = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), escaped).encode("latin-1")
        self.assertEqual(sent, self.probes.DNS_QUERY)


if __name__ == "__main__":
    unittest.main()
