"""The OVF parser, the network layout check and the manifest."""

import hashlib
import io
import unittest

from helpers import OVF, in_vm

from whonix_vmware import common, ovf


class LayoutTest(unittest.TestCase):
    """Whonix needs exactly one Gateway (NAT + internal) and one Workstation
    (internal only) on the same internal network. Anything else is refused."""

    def test_expected_layout_accepted(self):
        layout = ovf.validate_layout(ovf.parse_ovf(OVF))
        self.assertEqual(layout.gateway.name, "Whonix-Gateway-T")
        self.assertEqual(layout.workstation.name, "Whonix-Workstation-T")
        self.assertEqual(layout.internal, "Whonix")

    def assert_refused(self, text: str):
        with self.assertRaises(common.ConversionError):
            ovf.validate_layout(ovf.parse_ovf(text))

    def test_bridged_workstation_refused(self):
        self.assert_refused(in_vm(OVF, "Whonix-Workstation-T", '<InternalNetwork name="Whonix"/>',
                                  '<BridgedInterface name="eth0"/>'))

    def test_workstation_with_nat_refused(self):
        self.assert_refused(in_vm(OVF, "Whonix-Workstation-T", '<InternalNetwork name="Whonix"/>', "<NAT/>"))

    def test_hostonly_gateway_uplink_refused(self):
        self.assert_refused(in_vm(OVF, "Whonix-Gateway-T", "<NAT/>\n            </Adapter>",
                                  '<HostOnlyInterface name="vboxnet0"/>\n            </Adapter>'))

    def test_mismatched_internal_networks_refused(self):
        self.assert_refused(in_vm(OVF, "Whonix-Workstation-T", 'name="Whonix"', 'name="Other"'))

    def test_extra_nic_refused(self):
        self.assert_refused(in_vm(OVF, "Whonix-Workstation-T", "</Network>",
                                  '<Adapter slot="1" enabled="true"><NAT/></Adapter></Network>'))

    def test_unknown_attachment_refused(self):
        self.assert_refused(in_vm(OVF, "Whonix-Workstation-T", '<InternalNetwork name="Whonix"/>',
                                  '<NATNetwork name="NatNetwork"/>'))

    def test_enabled_but_unattached_adapter_refused(self):
        # Skipping it would shift eth0/eth1 numbering inside the guest.
        self.assert_refused(in_vm(OVF, "Whonix-Gateway-T", '<Adapter slot="2" enabled="false"><NAT/></Adapter>',
                                  '<Adapter slot="2" enabled="true"></Adapter>'))

    def test_missing_virtualbox_network_section_refused(self):
        # Without it only the generic OVF section is left, whose network
        # names say nothing reliable about isolation.
        start = OVF.index("<Network>", OVF.index('<VirtualSystem ovf:id="Whonix-Workstation-T">'))
        end = OVF.index("</Network>", start) + len("</Network>")
        with self.assertRaises(common.ConversionError):
            ovf.parse_ovf(OVF[:start] + OVF[end:])

    def test_missing_virtualbox_section_refused(self):
        start = OVF.index("<vbox:Machine", OVF.index('<VirtualSystem ovf:id="Whonix-Workstation-T">'))
        end = OVF.index("</vbox:Machine>", start) + len("</vbox:Machine>")
        with self.assertRaises(common.ConversionError):
            ovf.parse_ovf(OVF[:start] + OVF[end:])

    def test_single_vm_refused(self):
        start = OVF.index('<VirtualSystem ovf:id="Whonix-Workstation-T">')
        end = OVF.index("</VirtualSystem>", start) + len("</VirtualSystem>")
        self.assert_refused(OVF[:start] + OVF[end:])


class ParseOvfTest(unittest.TestCase):
    def setUp(self):
        self.vms = ovf.parse_ovf(OVF)

    def test_finds_both_vms_in_order(self):
        self.assertEqual([v.name for v in self.vms], ["Whonix-Gateway-T", "Whonix-Workstation-T"])

    def test_cpu_memory_and_units(self):
        gw, ws = self.vms
        self.assertEqual(gw.cpus, 3)
        self.assertEqual(gw.memory_mb, 772)  # rounded up to a multiple of 4
        self.assertEqual(ws.cpus, 2)
        self.assertEqual(ws.memory_mb, 2048)

    def test_disks_resolved_to_files(self):
        gw, ws = self.vms
        self.assertEqual(gw.disks, ["Whonix-Gateway-T-disk001.vmdk"])
        self.assertEqual(ws.disks, ["Whonix-Workstation-T-disk002.vmdk"])

    def test_active_vbox_attachment_used_not_disabled_modes(self):
        gw, ws = self.vms
        self.assertEqual(gw.nics, [("nat", None), ("lan", "Whonix")])
        self.assertEqual(ws.nics, [("lan", "Whonix")])

    def test_firmware(self):
        gw, ws = self.vms
        self.assertEqual(gw.firmware, "bios")
        self.assertEqual(ws.firmware, "efi")

    def test_rejects_path_traversal_in_disk_href(self):
        bad = OVF.replace("Whonix-Gateway-T-disk001.vmdk", "../evil.vmdk")
        with self.assertRaises(common.ConversionError):
            ovf.parse_ovf(bad)


class ManifestTest(unittest.TestCase):
    def test_parse_and_verify(self):
        data = b"hello"
        mf = f"SHA1 (a.vmdk) = {hashlib.sha1(data).hexdigest()}\n"
        entries = ovf.parse_manifest(mf)
        self.assertEqual(entries["a.vmdk"][0], "sha1")
        ovf.copy_verified("a.vmdk", io.BytesIO(data), entries)
        with self.assertRaises(common.ConversionError):
            ovf.copy_verified("a.vmdk", io.BytesIO(b"tampered"), entries)

    def test_unlisted_file_refused(self):
        entries = ovf.parse_manifest(f"SHA1 (a.vmdk) = {hashlib.sha1(b'x').hexdigest()}\n")
        with self.assertRaises(common.ConversionError):
            ovf.copy_verified("b.vmdk", io.BytesIO(b"x"), entries)

    def test_duplicate_entries_refused(self):
        line = f"SHA1 (a.vmdk) = {hashlib.sha1(b'x').hexdigest()}\n"
        with self.assertRaises(common.ConversionError):
            ovf.parse_manifest(line + line)


if __name__ == "__main__":
    unittest.main()
