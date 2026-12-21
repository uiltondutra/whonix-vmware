"""The throwaway test VM that proves the isolation check's capture works:
built from Debian's nocloud image, it sends the probes by itself."""

import hashlib
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import TOOLS, guest_stat, make_gpt_ext4_raw, read_guest_file

from whonix_vmware import common, isolation, testvm

SUMS = ("aaaa  debian-13-generic-amd64.qcow2\n"
        "bbbb  debian-13-nocloud-amd64.qcow2\n")


def decode_printf(text: str) -> bytes:
    escaped = re.search(r'printf "(.*?)" >', text).group(1)
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), escaped).encode("latin-1")


class ChecksumTest(unittest.TestCase):
    def test_finds_the_image(self):
        self.assertEqual(testvm.expected_sha512(SUMS, "debian-13-nocloud-amd64.qcow2"), "bbbb")

    def test_missing_image(self):
        with self.assertRaises(common.ConversionError):
            testvm.expected_sha512(SUMS, "debian-13-nocloud-arm64.qcow2")

    def test_download_is_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            src = tmp / "image"
            src.write_bytes(b"debian")
            good = hashlib.sha512(b"debian").hexdigest()
            testvm.download(src.as_uri(), tmp / "ok", good)
            self.assertEqual((tmp / "ok").read_bytes(), b"debian")
            with self.assertRaises(common.ConversionError):
                testvm.download(src.as_uri(), tmp / "bad", "0" * 128)
            self.assertFalse((tmp / "bad").exists())
            self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["image", "ok"])


class ProbeServiceTest(unittest.TestCase):
    def test_sends_the_same_probes_as_the_workstation(self):
        script = testvm.PROBE_SCRIPT
        self.assertTrue(script.startswith("#!/bin/bash\n"))
        for target in ("/dev/tcp/1.1.1.1/47123", "/dev/tcp/2606:4700:4700::1111/47123", "/dev/udp/9.9.9.9/53"):
            self.assertIn(target, script)
        self.assertEqual(decode_printf(script), decode_printf("\n".join(isolation.TEST_VM_PROBES)))

    def test_service_starts_after_the_network(self):
        unit = testvm.PROBE_UNIT
        self.assertIn(f"ExecStart={testvm.GUEST_PROBE_SCRIPT}", unit)
        self.assertIn("Wants=network-online.target", unit)
        self.assertIn("WantedBy=multi-user.target", unit)


class TestVmxTest(unittest.TestCase):
    def test_one_nat_adapter_and_nothing_shared(self):
        vmx = testvm.render_test_vmx("disk.vmdk")
        settings = dict(re.findall(r'^(\S+) = "(.*)"$', vmx, re.M))
        self.assertEqual(settings["ethernet0.present"], "TRUE")
        self.assertEqual(settings["ethernet0.connectionType"], "nat")
        self.assertFalse(any(k.startswith("ethernet1") for k in settings))
        self.assertEqual(settings["sata0:0.fileName"], "disk.vmdk")
        self.assertEqual(settings["isolation.tools.copy.disable"], "TRUE")
        self.assertEqual(settings["sharedFolder.maxNum"], "0")
        self.assertEqual(settings["displayName"], testvm.TEST_VM_NAME)


@unittest.skipUnless(all(__import__("shutil").which(t) for t in TOOLS), "needs " + ", ".join(TOOLS))
class BuildTest(unittest.TestCase):
    def test_builds_once_and_reuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            raw = tmp / "debian.raw"
            make_gpt_ext4_raw(raw, {"etc/os-release": 'NAME="Debian GNU/Linux"\n',
                                    "etc/systemd/system/multi-user.target.wants/.keep": "",
                                    "usr/local/sbin/.keep": ""}, tmp)
            image = tmp / "debian.qcow2"
            subprocess.run(["qemu-img", "convert", "-q", "-O", "qcow2", str(raw), str(image)], check=True)

            def fake_fetch(dest: Path) -> None:
                dest.write_bytes(image.read_bytes())

            out = tmp / "VMs"
            with mock.patch.object(testvm, "fetch_image", side_effect=fake_fetch) as fetch:
                vmx = testvm.build_test_vm(out)
                self.assertEqual(testvm.build_test_vm(out), vmx)  # the second time it is reused
            self.assertEqual(fetch.call_count, 1)
            self.assertEqual(vmx, out / testvm.TEST_VM_NAME / f"{testvm.TEST_VM_NAME}.vmx")
            self.assertIn('ethernet0.connectionType = "nat"', vmx.read_text())
            disk = vmx.parent / f"{testvm.TEST_VM_NAME}.vmdk"
            self.assertEqual(read_guest_file(disk, testvm.GUEST_PROBE_SCRIPT, tmp), testvm.PROBE_SCRIPT)
            self.assertIn("Mode:  0755", guest_stat(disk, testvm.GUEST_PROBE_SCRIPT, tmp))
            self.assertEqual(read_guest_file(disk, testvm.GUEST_PROBE_UNIT, tmp), testvm.PROBE_UNIT)
            link = guest_stat(disk, testvm.GUEST_PROBE_WANTS, tmp)
            self.assertIn("Type: symlink", link)
            self.assertIn(f'Fast link dest: "{testvm.GUEST_PROBE_UNIT}"', link)
            self.assertEqual(sorted(p.name for p in vmx.parent.iterdir()),
                             [f"{testvm.TEST_VM_NAME}.vmdk", f"{testvm.TEST_VM_NAME}.vmx"])


if __name__ == "__main__":
    unittest.main()


class RemoveTest(unittest.TestCase):
    def test_removes_the_test_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / testvm.TEST_VM_NAME
            folder.mkdir()
            vmx = folder / f"{testvm.TEST_VM_NAME}.vmx"
            vmx.write_text("")
            (folder / "vmware.log").write_text("")
            testvm.remove_test_vm(vmx)
            self.assertFalse(folder.exists())
            self.assertTrue(Path(tmp).exists())

    def test_refuses_any_other_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("Whonix-Workstation-LXQt", "my-test-VM"):
                folder = Path(tmp) / name
                folder.mkdir()
                (folder / f"{name}.vmx").write_text("")
                with self.assertRaises(ValueError):
                    testvm.remove_test_vm(folder / f"{name}.vmx")
                self.assertTrue(folder.exists())

