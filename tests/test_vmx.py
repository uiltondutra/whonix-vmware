"""The VMware machine files."""

import unittest

from helpers import OVF, PVN

from whonix_vmware import ovf
from whonix_vmware import vmx as vmx_file


class VmxTest(unittest.TestCase):
    def test_gateway_vmx(self):
        gw = ovf.parse_ovf(OVF)[0]
        vmx = vmx_file.render_vmx(gw, ["Whonix-Gateway-T.vmdk"], hw_version=21, lan_pvn=PVN)
        self.assertIn('ethernet0.connectionType = "nat"', vmx)
        self.assertIn('ethernet1.connectionType = "pvn"', vmx)
        self.assertIn(f'ethernet1.pvnID = "{PVN}"', vmx)
        self.assertIn('sata0:0.fileName = "Whonix-Gateway-T.vmdk"', vmx)
        self.assertIn('memsize = "772"', vmx)
        self.assertIn('numvcpus = "3"', vmx)
        self.assertIn('firmware = "bios"', vmx)
        self.assertIn('tools.syncTime = "FALSE"', vmx)
        self.assertIn('isolation.tools.copy.disable = "TRUE"', vmx)

    def test_workstation_has_no_nat(self):
        ws = ovf.parse_ovf(OVF)[1]
        vmx = vmx_file.render_vmx(ws, ["ws.vmdk"], hw_version=21, lan_pvn=PVN)
        self.assertNotIn('"nat"', vmx)
        self.assertIn('ethernet0.connectionType = "pvn"', vmx)

    def test_hardening_from_whonix_vmware_wiki(self):
        vmx = vmx_file.render_vmx(ovf.parse_ovf(OVF)[0], ["d.vmdk"], hw_version=21, lan_pvn=PVN)
        for line in ['printer.present = "FALSE"', 'mks.enable3d = "FALSE"', 'usb.present = "FALSE"',
                     'sound.present = "FALSE"', 'floppy0.present = "FALSE"',
                     'tools.remindInstall = "FALSE"', 'tools.upgrade.policy = "manual"',
                     'rtc.diffFromUTC = "0"']:
            self.assertIn(line, vmx)
        self.assertNotIn("cdrom", vmx.lower())

    def test_nic_pci_slots_pinned_so_eth0_stays_nat(self):
        vmx = vmx_file.render_vmx(ovf.parse_ovf(OVF)[0], ["d.vmdk"], hw_version=21, lan_pvn=PVN)
        self.assertIn('ethernet0.pciSlotNumber = "160"', vmx)
        self.assertIn('ethernet1.pciSlotNumber = "192"', vmx)

    def test_random_segment_ids_differ(self):
        a, b = vmx_file.random_pvn_id(), vmx_file.random_pvn_id()
        self.assertNotEqual(a, b)
        self.assertRegex(a, r"^52( [0-9a-f]{2}){7}-[0-9a-f]{2}( [0-9a-f]{2}){7}$")


if __name__ == "__main__":
    unittest.main()
