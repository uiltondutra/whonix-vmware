"""Whole conversions of a small test OVA, signed with a throwaway key."""

import contextlib
import fcntl
import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import (
    DHCPD_CONF,
    NAT_CONF,
    OVF,
    SETUP,
    guest_files,
    guest_stat,
    listing,
    make_gpt_ext4_vmdk,
    make_signing_key,
    read_guest_file,
    sign,
)

from whonix_vmware import cli, common, convert, desktop, guestfs, guestnet, isolation, prefs, signature, systemcheck


class EndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = Path(tempfile.mkdtemp(prefix="whonix-vmware-keys-"))
        cls.home = cls.keys / "whonix"
        cls.fpr, cls.pub = make_signing_key(cls.home, "Whonix")
        cls.real_fpr = signature.WHONIX_SIGNING_KEY_FPR
        signature.WHONIX_SIGNING_KEY_FPR = cls.fpr  # the test key plays Whonix's signing key

    @classmethod
    def tearDownClass(cls):
        signature.WHONIX_SIGNING_KEY_FPR = cls.real_fpr
        subprocess.run(["gpgconf", "--homedir", str(cls.home), "--kill", "all"], capture_output=True)
        shutil.rmtree(cls.keys, ignore_errors=True)

    def _make_ova(self, tmp: Path, ws_files: dict[str, str] | None = None,
                  gw_files: dict[str, str] | None = None, unlisted: str | None = None,
                  name: str = "Whonix-T.ova") -> Path:
        src = tmp / f"src-{name}"
        src.mkdir()
        names = ["Whonix-Gateway-T-disk001.vmdk", "Whonix-Workstation-T-disk002.vmdk"]
        # gw_files is merged into a working Gateway; a None value removes a file.
        make_gpt_ext4_vmdk(src / names[0], guest_files("gateway", gw_files), tmp)
        make_gpt_ext4_vmdk(src / names[1], guest_files("workstation", ws_files), tmp)
        (src / "t.ovf").write_text(OVF)
        mf = "".join(f"SHA1 ({p.name}) = {hashlib.sha1(p.read_bytes()).hexdigest()}\n"
                     for p in [src / "t.ovf", *(src / n for n in names)] if p.name != unlisted)
        (src / "t.mf").write_text(mf)
        ova = tmp / name
        with tarfile.open(ova, "w") as tar:
            for n in ["t.ovf", *names, "t.mf"]:
                tar.add(src / n, arcname=n)
        sign(self.home, ova)
        shutil.copy(self.pub, tmp / "derivative.asc")
        return ova

    def _vmware_cfg(self, tmp: Path) -> Path:
        cfg = tmp / "etc-vmware"
        (cfg / "vmnet8" / "nat").mkdir(parents=True)
        (cfg / "vmnet8" / "nat" / "nat.conf").write_text(NAT_CONF)
        (cfg / "vmnet8" / "dhcpd").mkdir(parents=True)
        (cfg / "vmnet8" / "dhcpd" / "dhcpd.conf").write_text(DHCPD_CONF)
        return cfg

    @staticmethod
    def pvn_of(vmx: Path) -> set[str]:
        return set(re.findall(r'^ethernet\d\.pvnID = "([^"]+)"', vmx.read_text(), re.M))

    def test_converts_synthetic_ova(self):
        with tempfile.TemporaryDirectory(prefix="with space ") as tmp:
            tmp = Path(tmp)  # a space in the path must not break the guest edit
            ova = self._make_ova(tmp)
            cfg = self._vmware_cfg(tmp)
            out = tmp / "out dir"
            rc = cli.main([str(ova), "-o", str(out), "--vmware-config-dir", str(cfg)])
            self.assertEqual(rc, 0)
            for vm in ["Whonix-Gateway-T", "Whonix-Workstation-T"]:
                vmx = out / "Whonix-T" / vm / f"{vm}.vmx"
                disk = out / "Whonix-T" / vm / f"{vm}.vmdk"
                self.assertTrue(vmx.is_file(), vmx)
                info = subprocess.run(["qemu-img", "info", str(disk)], capture_output=True, text=True,
                                      check=True).stdout
                self.assertIn("monolithicSparse", info)
            self.assertEqual(sorted(p.name for p in (out / "Whonix-T").iterdir()),
                             ["Whonix-Gateway-T", "Whonix-Workstation-T", "whonix-vmware.json"])
            patched = read_guest_file(out / "Whonix-T" / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmdk",
                                      guestnet.GUEST_INTERFACES, tmp)
            self.assertIn("address 192.168.223.15", patched)
            self.assertIn("gateway 192.168.223.2", patched)
            self.assertIn("address 10.152.152.10", patched)
            gw_pvn = self.pvn_of(out / "Whonix-T" / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmx")
            ws_pvn = self.pvn_of(out / "Whonix-T" / "Whonix-Workstation-T" / "Whonix-Workstation-T.vmx")
            self.assertEqual(len(gw_pvn), 1)
            self.assertEqual(gw_pvn, ws_pvn)  # the pair shares its own segment
            for vm in ["Whonix-Gateway-T", "Whonix-Workstation-T"]:
                disk = out / "Whonix-T" / vm / f"{vm}.vmdk"
                with self.subTest(vm):
                    conf = read_guest_file(disk, systemcheck.SYSTEMCHECK_CONF, tmp)
                    self.assertIn('systemcheck_skip_functions+=" check_virtualizer "', conf)
                    stat = guest_stat(disk, systemcheck.SYSTEMCHECK_CONF, tmp)
                    self.assertIn("Mode:  0644", stat)  # systemcheck refuses world-writable files
                    self.assertRegex(stat, r"User:\s+0\s+Group:\s+0")

    def test_vmware_warning_hidden_with_keep_guest_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            self.assertEqual(cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"]), 0)
            ws = tmp / "out" / "Whonix-T" / "Whonix-Workstation-T" / "Whonix-Workstation-T.vmdk"
            self.assertIn("check_virtualizer", read_guest_file(ws, systemcheck.SYSTEMCHECK_CONF, tmp))

    def test_guest_without_systemcheck_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            gone = {"etc/systemcheck.d/30_default.conf": None}
            ova = self._make_ova(tmp, gw_files=gone, ws_files=gone)
            self.assertEqual(cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"]), 0)
            ws = tmp / "out" / "Whonix-T" / "Whonix-Workstation-T" / "Whonix-Workstation-T.vmdk"
            raw = tmp / "ws.raw"
            subprocess.run(["qemu-img", "convert", "-O", "raw", str(ws), str(raw)], check=True)
            self.assertIsNone(guestfs.guest_file_kind(f"{raw}?offset={2048 * 512}", "/etc/systemcheck.d"))

    def test_default_output_is_vmwares_vm_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            home = tmp / "home"
            (home / ".vmware").mkdir(parents=True)
            (home / ".vmware" / "preferences").write_text(f'prefvmx.defaultVMPath = "{tmp / "VMs"}"\n')
            with mock.patch.dict(os.environ, {"HOME": str(home)}):
                self.assertEqual(cli.main([str(ova), "--keep-guest-network"]), 0)
            self.assertTrue((tmp / "VMs" / "Whonix-T" / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmx").is_file())

    def test_isolation_probes_copied_into_the_workstation_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            out = tmp / "out"
            self.assertEqual(cli.main([str(ova), "-o", str(out), "--keep-guest-network"]), 0)
            ws = out / "Whonix-T" / "Whonix-Workstation-T" / "Whonix-Workstation-T.vmdk"
            gw = out / "Whonix-T" / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmdk"
            source = (Path(__file__).resolve().parent.parent / "vm-scripts" /
                      "whonix-vmware-isolation-probes").read_text()
            self.assertEqual(read_guest_file(ws, isolation.GUEST_PROBES_PATH, tmp), source)
            stat = guest_stat(ws, isolation.GUEST_PROBES_PATH, tmp)
            self.assertIn("Mode:  0755", stat)
            self.assertRegex(stat, r"User:\s+0\s+Group:\s+0")
            self.assertNotIn("Inode:", guest_stat(gw, isolation.GUEST_PROBES_PATH, tmp))

    def test_lan_segment_named_in_vmware(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            home = tmp / "home"
            (home / ".vmware").mkdir(parents=True)
            prefs_file = home / ".vmware" / "preferences"
            prefs_file.write_text('.encoding = "UTF-8"\n')
            with mock.patch.dict(os.environ, {"HOME": str(home)}), mock.patch.object(prefs, "vmware_is_open",
                                                                                   return_value=False):
                self.assertEqual(cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"]), 0)
            vmx = (tmp / "out" / "Whonix-T" / "Whonix-Workstation-T" / "Whonix-Workstation-T.vmx").read_text()
            pvn = re.search(r'^ethernet0\.pvnID = "(.*)"', vmx, re.M).group(1)
            text = prefs_file.read_text()
            self.assertIn('pref.namedPVNs0.name = "Whonix Whonix-T"', text)
            self.assertIn(f'pref.namedPVNs0.pvnID = "{pvn}"', text)

    def test_vmware_preferences_problems_do_not_fail_the_conversion(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            home = tmp / "home"
            home.mkdir()
            (home / ".vmware").write_text("not a folder")  # so the preferences can't be written
            printed = io.StringIO()
            with mock.patch.dict(os.environ, {"HOME": str(home)}), contextlib.redirect_stdout(printed):
                self.assertEqual(cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"]), 0)
            self.assertIn("could not name the LAN segment", printed.getvalue())

    def test_note_when_vmware_is_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            printed = io.StringIO()
            with mock.patch.object(prefs, "vmware_is_open", return_value=True), \
                    contextlib.redirect_stdout(printed):
                self.assertEqual(cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"]), 0)
            self.assertIn("close VMware Workstation and open it again", printed.getvalue())

    def test_each_conversion_gets_its_own_segment(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            ids = []
            for out in ("a", "b"):
                rc = cli.main([str(ova), "-o", str(tmp / out), "--keep-guest-network"])
                self.assertEqual(rc, 0)
                ids.append(self.pvn_of(tmp / out / "Whonix-T" / "Whonix-Workstation-T" / "Whonix-Workstation-T.vmx"))
            self.assertNotEqual(ids[0], ids[1])

    def test_ova_without_manifest_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            stripped = tmp / "stripped" / ova.name
            stripped.parent.mkdir()
            with tarfile.open(ova) as src, tarfile.open(stripped, "w") as dst:
                for member in src.getmembers():
                    if not member.name.endswith(".mf"):
                        dst.addfile(member, src.extractfile(member))
            shutil.copy(ova.parent / "derivative.asc", stripped.parent)
            sign(self.home, stripped)
            rc = cli.main([str(stripped), "-o", str(tmp / "out"), "--keep-guest-network"])
            self.assertEqual(rc, 1)
            self.assertEqual(listing(tmp / "out"), [])

    def test_unlisted_disk_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp, unlisted="Whonix-Workstation-T-disk002.vmdk")
            rc = cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"])
            self.assertEqual(rc, 1)
            self.assertFalse((tmp / "out" / "Whonix-T").exists())

    def test_gateway_check_stops_the_conversion(self):
        # with an explicit address too, so the Gateway is also being edited
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp, gw_files={"etc/torrc.d/70_exit.conf": "ORPort 443\n"})
            rc = cli.main([str(ova), "-o", str(tmp / "out"),
                           "--gateway-address", "192.168.1.50/24", "--gateway-router", "192.168.1.1"])
            self.assertEqual(rc, 1)
            self.assertFalse((tmp / "out" / "Whonix-T").exists())

    def test_workstation_check_stops_the_conversion(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp, ws_files={"usr/sbin/dhclient": "#!/bin/sh\n"})
            self.assertEqual(cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"]), 1)
            self.assertFalse((tmp / "out" / "Whonix-T").exists())

    def test_unpatchable_gateway_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp, gw_files={guestnet.GUEST_INTERFACES.lstrip("/"): None})  # no interfaces file
            out = tmp / "out"
            rc = cli.main([str(ova), "-o", str(out),
                           "--vmware-config-dir", str(self._vmware_cfg(tmp))])
            self.assertEqual(rc, 1)
            self.assertFalse((out / "Whonix-T").exists())

    def test_force_keeps_old_bundle_when_conversion_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            out = tmp / "out"
            args = [str(ova), "-o", str(out), "--keep-guest-network"]
            self.assertEqual(cli.main(args), 0)
            bundle = out / "Whonix-T"
            before = {p.relative_to(bundle): p.read_bytes() for p in bundle.rglob("*.vmx")}
            real = convert.convert_disk
            calls = []

            def failing(*a, **kw):
                calls.append(a)
                if len(calls) == 2:
                    raise common.ConversionError("simulated failure")
                return real(*a, **kw)

            convert.convert_disk = failing
            try:
                self.assertEqual(cli.main([*args, "--force"]), 1)
            finally:
                convert.convert_disk = real
            after = {p.relative_to(bundle): p.read_bytes() for p in bundle.rglob("*.vmx")}
            self.assertEqual(before, after)
            self.assertEqual(listing(out), ["Whonix-T"])  # no leftovers

    # --- signatures

    def test_signature_from_another_key_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            _, other_pub = make_signing_key(tmp / "other", "Mallory")
            sign(tmp / "other", ova)
            shutil.copy(other_pub, tmp / "derivative.asc")
            rc = cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"])
            subprocess.run(["gpgconf", "--homedir", str(tmp / "other"), "--kill", "all"], capture_output=True)
            self.assertEqual(rc, 1)
            self.assertEqual(listing(tmp / "out"), [])  # nothing converted

    def test_tampered_image_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            with open(ova, "ab") as f:
                f.write(b"\0" * 512)
            rc = cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"])
            self.assertEqual(rc, 1)

    def test_signature_for_another_file_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            sign(self.home, ova, notation="Whonix-Other.ova")
            rc = cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"])
            self.assertEqual(rc, 1)

    def test_signature_without_file_name_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            sign(self.home, ova, notation="")
            rc = cli.main([str(ova), "-o", str(tmp / "out"), "--keep-guest-network"])
            self.assertEqual(rc, 1)

    def test_converts_the_bytes_it_verified(self):
        """Swapping the file after the signature check must not change what is converted."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            evil = self._make_ova(tmp, ws_files={"etc/evil": "x\n"}, name="evil.ova")
            real = convert.verify_signature
            seen = {}

            def verify_then_swap(*a, **kw):
                result = real(*a, **kw)
                shutil.copy(evil, ova)  # an attacker replaces the file right after the check
                seen["called"] = True
                return result

            convert.verify_signature = verify_then_swap
            try:
                rc = cli.main([str(ova), "-o", str(tmp / "out"),
                               "--keep-guest-network"])
            finally:
                convert.verify_signature = real
            self.assertTrue(seen)
            self.assertEqual(rc, 0)
            ws = tmp / "out" / "Whonix-T" / "Whonix-Workstation-T" / "Whonix-Workstation-T.vmdk"
            raw = tmp / "ws.raw"
            subprocess.run(["qemu-img", "convert", "-O", "raw", str(ws), str(raw)], check=True)
            self.assertIsNone(guestfs.guest_file_kind(f"{raw}?offset={2048 * 512}", "/etc/evil"))

    def test_failed_run_keeps_the_lock_file(self):
        """Deleting the lock file on failure would let a second run lock a new
        file at the same path while the first still holds the old one."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            Path(f"{ova}.asc").unlink()  # fails after the lock is taken
            out = tmp / "new-out"
            real = cli.lock_output
            inodes = {}

            def remember(out_root):
                handle = real(out_root)
                inodes["held"] = os.fstat(handle.fileno()).st_ino
                return handle

            cli.lock_output = remember
            try:
                rc = cli.main([str(ova), "-o", str(out), "--keep-guest-network"])
            finally:
                cli.lock_output = real
            self.assertEqual(rc, 1)
            self.assertEqual((out / convert.LOCK_FILE).stat().st_ino, inodes["held"])

    def test_second_conversion_into_same_folder_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            out = tmp / "out"
            out.mkdir()
            active = out / ".Other.new-abc123"  # staging of a conversion that is still running
            active.mkdir()
            with open(out / convert.LOCK_FILE, "w") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                rc = cli.main([str(ova), "-o", str(out), "--keep-guest-network"])
            self.assertEqual(rc, 1)
            self.assertTrue(active.exists())
            self.assertFalse((out / "Whonix-T").exists())

    def test_missing_signature_refused_unless_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            Path(f"{ova}.asc").unlink()
            base = [str(ova), "-o", str(tmp / "out"), "--keep-guest-network"]
            self.assertEqual(cli.main(base), 1)
            self.assertEqual(cli.main([*base, "--skip-signature-check"]), 0)

    # --- interrupted replacement

    def test_interrupted_replacement_is_recovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            out = tmp / "out"
            leftover = out / ".Whonix-T.old-abc123"  # the only copy, after a crash mid-swap
            leftover.mkdir(parents=True)
            (leftover / "marker").write_text("only copy")
            (out / ".Whonix-T.new-def456").mkdir()  # an incomplete staging folder
            args = [str(ova), "-o", str(out), "--keep-guest-network"]
            self.assertEqual(cli.main(args), 1)  # restored, so now it "already exists"
            self.assertEqual((out / "Whonix-T" / "marker").read_text(), "only copy")
            self.assertEqual(listing(out), ["Whonix-T"])

    def test_stale_backup_removed_when_bundle_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            out = tmp / "out"
            args = [str(ova), "-o", str(out), "--keep-guest-network"]
            self.assertEqual(cli.main(args), 0)
            (out / ".Whonix-T.old-abc123").mkdir()  # crash after publishing the new bundle
            self.assertEqual(cli.main([*args, "--force"]), 0)
            self.assertEqual(listing(out), ["Whonix-T"])

    def test_lock_appearing_during_conversion_keeps_old_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            out = tmp / "out"
            args = [str(ova), "-o", str(out), "--keep-guest-network"]
            self.assertEqual(cli.main(args), 0)
            bundle = out / "Whonix-T"
            before = sorted(str(p.relative_to(bundle)) for p in bundle.rglob("*"))
            real = convert.convert_disk

            def open_in_vmware(*a, **kw):
                (bundle / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmx.lck").mkdir(exist_ok=True)
                return real(*a, **kw)

            convert.convert_disk = open_in_vmware
            try:
                self.assertEqual(cli.main([*args, "--force"]), 1)
            finally:
                convert.convert_disk = real
            (bundle / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmx.lck").rmdir()
            self.assertEqual(sorted(str(p.relative_to(bundle)) for p in bundle.rglob("*")), before)
            self.assertEqual(listing(out), ["Whonix-T"])

    # --- Gateway addresses

    def test_each_gateway_gets_its_own_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            cfg = self._vmware_cfg(tmp)
            out = tmp / "out"
            addrs = {}
            for name in ("Whonix-A.ova", "Whonix-B.ova"):
                ova = self._make_ova(tmp, name=name)
                self.assertEqual(cli.main([str(ova), "-o", str(out),
                                           "--vmware-config-dir", str(cfg)]), 0)
                bundle = out / name.removesuffix(".ova")
                patched = read_guest_file(bundle / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmdk",
                                          guestnet.GUEST_INTERFACES, tmp)
                addrs[name] = re.search(r"address (192\.168\.223\.\d+)", patched).group(1)
            self.assertEqual(addrs, {"Whonix-A.ova": "192.168.223.15", "Whonix-B.ova": "192.168.223.16"})
            # Converting A again keeps its address instead of taking a new one.
            ova = tmp / "Whonix-A.ova"
            self.assertEqual(cli.main([str(ova), "-o", str(out), "--force",
                                       "--vmware-config-dir", str(cfg)]), 0)
            patched = read_guest_file(out / "Whonix-A" / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmdk",
                                      guestnet.GUEST_INTERFACES, tmp)
            self.assertIn("address 192.168.223.15", patched)

    def test_explicit_address_used_by_another_gateway_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out = tmp / "out"
            explicit = ["--gateway-address", "192.168.1.50/24", "--gateway-router", "192.168.1.1"]
            a = self._make_ova(tmp, name="Whonix-A.ova")
            self.assertEqual(cli.main([str(a), "-o", str(out), *explicit]), 0)
            b = self._make_ova(tmp, name="Whonix-B.ova")
            self.assertEqual(cli.main([str(b), "-o", str(out), *explicit]), 1)

    def test_force_refuses_vm_in_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            out = tmp / "out"
            args = [str(ova), "-o", str(out), "--keep-guest-network"]
            self.assertEqual(cli.main(args), 0)
            (out / "Whonix-T" / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmx.lck").mkdir()
            self.assertEqual(cli.main([*args, "--force"]), 1)

    def hide_guest_tools(self, hidden=("sfdisk", "debugfs", "e2fsck")):
        """Pretend these tools are not installed."""
        real = shutil.which
        shutil.which = lambda tool, *a, **kw: None if tool in hidden else real(tool, *a, **kw)
        self.addCleanup(setattr, shutil, "which", real)

    def test_guest_tools_always_needed(self):
        """The Gateway is always inspected (client-only check), so even a
        conversion that edits nothing needs the guest tools."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            self.hide_guest_tools()
            for extra in (["--gateway-address", "192.168.1.50/24", "--gateway-router", "192.168.1.1"],
                          ["--keep-guest-network", "--desktop-integration"], ["--keep-guest-network"]):
                with self.subTest(extra=extra):
                    rc = cli.main([str(ova), "-o", str(tmp / "out"), *extra])
                    self.assertEqual(rc, 1)
                    self.assertFalse((tmp / "out" / "Whonix-T").exists())

    def test_e2fsck_always_needed(self):
        """Both VMs get the systemcheck setting, so a disk is always written
        and then checked, even with --keep-guest-network."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            self.hide_guest_tools(hidden=("e2fsck",))
            self.assertEqual(cli.main([str(ova), "-o", str(tmp / "a"), "--keep-guest-network"]), 1)
            self.assertFalse((tmp / "a" / "Whonix-T").exists())

    def memsize(self, out: Path, vm: str) -> str:
        return re.search(r'^memsize = "(\d+)"', (out / "Whonix-T" / vm / f"{vm}.vmx").read_text(), re.M).group(1)

    def test_workstation_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)  # the image gives the Workstation 2048 MiB and the Gateway 772
            self.assertEqual(cli.main([str(ova), "-o", str(tmp / "a"), "--keep-guest-network"]), 0)
            self.assertEqual(self.memsize(tmp / "a", "Whonix-Workstation-T"), "3072")  # 3 GB by default
            self.assertEqual(self.memsize(tmp / "a", "Whonix-Gateway-T"), "772")  # the Gateway keeps the image's
            self.assertEqual(cli.main([str(ova), "-o", str(tmp / "b"), "--keep-guest-network",
                                       "--workstation-memory", "6144"]), 0)
            self.assertEqual(self.memsize(tmp / "b", "Whonix-Workstation-T"), "6144")

    def test_explicit_gateway_address_written_to_guest(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp)
            out = tmp / "out"
            rc = cli.main([str(ova), "-o", str(out), "--hw-version", "19",
                           "--gateway-address", "192.168.1.50/24", "--gateway-router", "192.168.1.1"])
            self.assertEqual(rc, 0)
            vmx = (out / "Whonix-T" / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmx").read_text()
            self.assertIn('virtualHW.version = "19"', vmx)
            patched = read_guest_file(out / "Whonix-T" / "Whonix-Gateway-T" / "Whonix-Gateway-T.vmdk",
                                      guestnet.GUEST_INTERFACES, tmp)
            self.assertIn("address 192.168.1.50", patched)
            self.assertIn("gateway 192.168.1.1", patched)

    def test_desktop_integration_installs_setup_command_in_gui_workstation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            status = "Package: xserver-xorg-core\nStatus: install ok installed\n"
            ova = self._make_ova(tmp, ws_files={"var/lib/dpkg/status": status})
            out = tmp / "out"
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                rc = cli.main([str(ova), "-o", str(out), "--desktop-integration",
                               "--gateway-address", "192.168.1.50/24", "--gateway-router", "192.168.1.1"])
            self.assertEqual(rc, 0)
            self.assertIn("screen resizing", printed.getvalue())
            self.assertNotIn("clipboard allowed", printed.getvalue())
            ws_dir = out / "Whonix-T" / "Whonix-Workstation-T"
            gw_dir = out / "Whonix-T" / "Whonix-Gateway-T"
            script = read_guest_file(ws_dir / "Whonix-Workstation-T.vmdk", desktop.GUEST_DESKTOP_SETUP_PATH, tmp)
            self.assertEqual(script, SETUP)
            stat = guest_stat(ws_dir / "Whonix-Workstation-T.vmdk", desktop.GUEST_DESKTOP_SETUP_PATH, tmp)
            self.assertIn("Mode:  0755", stat)
            self.assertRegex(stat, r"User:\s+0\s+Group:\s+0")
            self.assertIn('isolation.tools.paste.disable = "FALSE"', (ws_dir / "Whonix-Workstation-T.vmx").read_text())
            self.assertIn('isolation.tools.paste.disable = "TRUE"', (gw_dir / "Whonix-Gateway-T.vmx").read_text())

    def test_desktop_integration_skips_workstation_without_desktop(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ova = self._make_ova(tmp, ws_files={"var/lib/dpkg/status": "Package: bash\nStatus: install ok installed\n"})
            out = tmp / "out"
            rc = cli.main([str(ova), "-o", str(out), "--desktop-integration",
                           "--keep-guest-network"])
            self.assertEqual(rc, 0)
            vmx = (out / "Whonix-T" / "Whonix-Workstation-T" / "Whonix-Workstation-T.vmx").read_text()
            self.assertIn('isolation.tools.paste.disable = "TRUE"', vmx)

    def test_nat_patch_can_be_skipped(self):
        args = cli.build_parser().parse_args(["x.ova", "--keep-guest-network"])
        self.assertTrue(args.keep_guest_network)


if __name__ == "__main__":
    unittest.main()
