"""The desktop integration and its guest setup script."""

import os
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

from helpers import DROPIN, OVF, PVN, SETUP, TOOLS_CONF

from whonix_vmware import cli, common, desktop, ovf
from whonix_vmware import vmx as vmx_file


class DesktopIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.gw, self.ws = ovf.parse_ovf(OVF)

    def test_only_workstations_qualify(self):
        self.assertFalse(vmx_file.is_workstation(self.gw))  # has the NAT uplink
        self.assertTrue(vmx_file.is_workstation(self.ws))

    def test_vmx_allows_clipboard_but_nothing_else(self):
        vmx = vmx_file.render_vmx(self.ws, ["d.vmdk"], hw_version=21, lan_pvn=PVN, desktop=True)
        self.assertIn('isolation.tools.copy.disable = "FALSE"', vmx)
        self.assertIn('isolation.tools.paste.disable = "FALSE"', vmx)
        self.assertIn('isolation.tools.dnd.disable = "TRUE"', vmx)
        self.assertIn('isolation.tools.hgfs.disable = "TRUE"', vmx)
        self.assertIn('tools.syncTime = "FALSE"', vmx)
        self.assertIn('tools.guestlib.enableHostInfo = "FALSE"', vmx)
        self.assertIn('svga.vramSize = "134217728"', vmx)

    def test_vmx_default_keeps_clipboard_off(self):
        vmx = vmx_file.render_vmx(self.ws, ["d.vmdk"], hw_version=21, lan_pvn=PVN)
        self.assertIn('isolation.tools.copy.disable = "TRUE"', vmx)
        self.assertIn('isolation.tools.paste.disable = "TRUE"', vmx)

    def test_render_refuses_desktop_on_gateway(self):
        with self.assertRaises(common.ConversionError):
            vmx_file.render_vmx(self.gw, ["d.vmdk"], hw_version=21, lan_pvn=PVN, desktop=True)

    def test_desktop_detection(self):
        def status(*pkgs):
            return "".join(f"Package: {p}\nStatus: install ok installed\nVersion: 1\n\n" for p in pkgs)
        self.assertTrue(desktop.has_desktop_packages(status("bash", "xwayland", "labwc")))  # Whonix 18 LXQt
        self.assertTrue(desktop.has_desktop_packages(status("xserver-xorg-core")))
        self.assertFalse(desktop.has_desktop_packages(status("bash", "xserver-common")))
        removed = "Package: xwayland\nStatus: deinstall ok config-files\n\n"
        self.assertFalse(desktop.has_desktop_packages(removed))

    def test_guest_setup_order_fails_closed(self):
        script = SETUP
        self.assertTrue(script.startswith("#!/bin/bash\n"))
        install = script.index("apt-get install")
        # Services are blocked, the start guard is in place and the unwanted
        # plugins are diverted BEFORE the packages are installed.
        hold = script.index('systemctl mask "${HELD_UNITS[@]}"')
        self.assertLess(hold, install)
        self.assertRegex(script, r"HELD_UNITS=\(open-vm-tools\.service ")
        # They are released only after the final check has passed.
        final_check = script.index("\ncheck\n", install)
        self.assertLess(final_check, script.index('systemctl unmask "${HELD_UNITS[@]}"'))
        self.assertLess(script.index("ExecStartPre="), install)
        self.assertLess(script.index("dpkg-divert"), install)
        self.assertIn("trap", script)
        self.assertIn("sysmaint", script)
        # Success is only reported once the service is really running.
        self.assertLess(script.index("systemctl restart open-vm-tools.service"),
                        script.index("systemctl is-active --quiet open-vm-tools.service"))
        self.assertLess(script.index("systemctl is-active --quiet open-vm-tools.service"), script.index("finished=1"))

    def test_guest_setup_leaves_other_policy_rc_d_alone(self):
        """/usr/sbin/policy-rc.d is shared by every package: an existing one
        must not stop the setup, and only a leftover of an interrupted run of
        this script (same content, owned by no package) is removed."""
        script = SETUP
        self.assertNotIn("not touching it", script)
        self.assertNotIn("> /usr/sbin/policy-rc.d", script)  # never written any more
        cleanup = script.index("removing /usr/sbin/policy-rc.d left by an interrupted run")
        self.assertIn("dpkg -S /usr/sbin/policy-rc.d", script[script.rindex("\nif ", 0, cleanup):cleanup])

    def test_guest_setup_enables_dynamic_resolution(self):
        command = 'enable_dynamic_resolution "$RESIZE_CONFIG"'
        self.assertLess(SETUP.index("systemctl is-active --quiet open-vm-tools.service"), SETUP.index(command))
        self.assertLess(SETUP.index(command), SETUP.index("finished=1"))

        # Exercise the configuration write without running the root-only setup.
        definitions = SETUP.split('\ncase "${1:-}" in', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            config_dir = Path(tmp) / "wlr-resize-watcher.d"
            config_dir.mkdir()
            disabled = "enable_dynamic_resolution=false\n"
            for name in ("40_workstation.conf", "45_configure-dynamic-resolution.conf", "50_user.conf"):
                (config_dir / name).write_text(disabled)
            subprocess.run(["bash", "-c", definitions + '\nenable_dynamic_resolution "$1"',
                            "setup", str(config_dir)], check=True)
            override = config_dir / "44_whonix-vmware.conf"
            # Whonix's wlr-resize-watcher reads these files as TOML.
            self.assertEqual(tomllib.loads(override.read_text()), {"enable_dynamic_resolution": True})
            self.assertEqual(override.stat().st_mode & 0o777, 0o644)
            for name in ("40_workstation.conf", "45_configure-dynamic-resolution.conf", "50_user.conf"):
                self.assertEqual((config_dir / name).read_text(), disabled)

    def test_save_display_settings(self):
        definitions = SETUP.split('\ncase "${1:-}" in', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            config_dir = Path(tmp) / "wlr-resize-watcher.d"
            autostart = Path(tmp) / "autostart" / "scale.desktop"
            subprocess.run(["bash", "-c", definitions + '\nsave_display_settings 1600x900 1.25 "$1" "$2"',
                            "setup", str(config_dir), str(autostart)], check=True)
            resolution = (config_dir / "48_whonix-vmware-display.conf").read_text()
            # Read as TOML, like Whonix's wlr-resize-watcher: the value must be a quoted string.
            self.assertEqual(tomllib.loads(resolution), {"standard_default_resolution": "1600x900"})
            self.assertIn(f"Exec={desktop.GUEST_DESKTOP_SETUP_PATH} --apply-scale 1.25", autostart.read_text())

    def test_apply_scale_to_enabled_wayland_outputs(self):
        definitions = SETUP.split('\ncase "${1:-}" in', 1)[0]
        stub = '''
wlr-randr() {
  if [ "$#" = 0 ]; then
    printf '%s\\n' 'Virtual-1' '  Enabled: yes' 'Virtual-2' '  Enabled: no' 'Virtual-3' '  Enabled: yes'
  else
    printf '%s\\n' "$@"
  fi
}
WAYLAND_DISPLAY=wayland-0 apply_display_scale 1.25
'''
        result = subprocess.run(["bash", "-c", definitions + stub], capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.splitlines(), ["--output", "Virtual-1", "--scale", "1.25",
                                                      "--output", "Virtual-3", "--scale", "1.25"])

    def test_setup_installs_wlr_randr(self):
        install = next(line for line in SETUP.splitlines() if line.startswith("apt-get install"))
        self.assertIn("wlr-randr", install.split())

    def test_display_commands_need_wlr_randr(self):
        """Without wlr-randr the scale would silently fail at every login, so
        both commands stop with a message instead (never asking for sudo)."""
        with tempfile.TemporaryDirectory() as tmp:
            os.symlink("/usr/bin/cat", Path(tmp) / "cat")  # the only program the script needs to get there
            env = {"PATH": tmp, "WAYLAND_DISPLAY": "wayland-0"}
            for args in (["--set-display", "1920x1080", "1.25"], ["--apply-scale", "1.25"]):
                with self.subTest(args=args):
                    result = subprocess.run(["/bin/bash", str(desktop.GUEST_DESKTOP_SETUP_SOURCE), *args],
                                            capture_output=True, text=True, env=env)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("wlr-randr is not installed", result.stderr)

    def test_setup_script_is_its_own_file(self):
        self.assertEqual(SETUP, desktop.GUEST_DESKTOP_SETUP_SOURCE.read_text())
        self.assertTrue(os.access(desktop.GUEST_DESKTOP_SETUP_SOURCE, os.X_OK))
        # The start check runs the command where the converter puts it.
        self.assertIn(f"ExecStartPre={desktop.GUEST_DESKTOP_SETUP_PATH} --check\n", DROPIN)
        self.assertIn(f"SELF={desktop.GUEST_DESKTOP_SETUP_PATH}\n", SETUP)

    def test_missing_setup_script_stops_before_converting(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            real = desktop.GUEST_DESKTOP_SETUP_SOURCE
            desktop.GUEST_DESKTOP_SETUP_SOURCE = tmp / "missing"
            self.addCleanup(setattr, desktop, "GUEST_DESKTOP_SETUP_SOURCE", real)
            with self.assertRaises(common.ConversionError):
                desktop.desktop_setup_script()
            ova = tmp / "nothing.ova"
            ova.write_bytes(b"")
            self.assertEqual(cli.main([str(ova), "-o", str(tmp / "out"), "--desktop-integration",
                                       "--skip-signature-check"]), 1)
            self.assertFalse((tmp / "out").exists())

    def test_power_scripts_disabled(self):
        for op in ("poweron", "poweroff", "resume", "suspend"):
            self.assertRegex(TOOLS_CONF, rf"(?m)^{op}-script=$")

    def test_guest_setup_allowlist(self):
        allowed = re.search(r"^allowed=\(\n(.*?)^\)", SETUP, re.M | re.S).group(1).split()
        self.assertEqual(sorted(allowed), sorted([
            "vmsvc/libresolutionKMS.so", "vmsvc/libpowerOps.so",
            "vmusr/libdndcp.so", "vmusr/libresolutionSet.so", "vmusr/libdesktopEvents.so"]))


class GuestSetupCheckTest(unittest.TestCase):
    """Runs the guest script's --check mode against a fake plugin tree."""

    def run_check(self, plugins: list[str] | None, conf: str | None, dropin: bool = True,
                  unreadable: str | None = None) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            script = tmp / "setup"
            script.write_text(SETUP)
            if plugins is not None:
                (tmp / "plugins").mkdir()
                for rel in plugins:
                    (tmp / "plugins" / rel).parent.mkdir(parents=True, exist_ok=True)
                    (tmp / "plugins" / rel).write_text("")
            if conf is not None:
                (tmp / "tools.conf").write_text(conf)
            if dropin:
                (tmp / "dropin.conf").write_text(DROPIN)
            if unreadable:
                (tmp / "plugins" / unreadable).mkdir(parents=True)
                (tmp / "plugins" / unreadable).chmod(0)
            env = {"PATH": "/usr/bin:/bin", "WHONIX_VMWARE_PLUGIN_ROOT": str(tmp / "plugins"),
                   "WHONIX_VMWARE_TOOLS_CONF": str(tmp / "tools.conf"),
                   "WHONIX_VMWARE_DROPIN": str(tmp / "dropin.conf")}
            try:
                return subprocess.run(["bash", str(script), "--check"], env=env, capture_output=True).returncode
            finally:
                if unreadable:
                    (tmp / "plugins" / unreadable).chmod(0o700)

    ALLOWED = ["vmsvc/libresolutionKMS.so", "vmsvc/libpowerOps.so", "vmusr/libdndcp.so",
               "vmusr/libresolutionSet.so", "vmusr/libdesktopEvents.so"]

    def test_allowed_plugins_pass(self):
        self.assertEqual(self.run_check(self.ALLOWED, TOOLS_CONF), 0)

    def test_extra_plugin_fails(self):
        self.assertNotEqual(self.run_check([*self.ALLOWED, "vmsvc/libguestInfo.so"], TOOLS_CONF), 0)

    def test_new_unknown_plugin_fails(self):
        self.assertNotEqual(self.run_check([*self.ALLOWED, "vmsvc/libsomethingNew.so"], TOOLS_CONF), 0)

    def test_missing_plugin_directory_fails(self):
        self.assertNotEqual(self.run_check(None, TOOLS_CONF), 0)

    def test_failed_scan_fails(self):
        self.assertNotEqual(self.run_check(self.ALLOWED, TOOLS_CONF, unreadable="vmsvc/hidden"), 0)

    def test_missing_start_guard_fails(self):
        self.assertNotEqual(self.run_check(self.ALLOWED, TOOLS_CONF, dropin=False), 0)

    def test_missing_config_fails(self):
        self.assertNotEqual(self.run_check(self.ALLOWED, None), 0)
        self.assertNotEqual(self.run_check(self.ALLOWED, "[guestinfo]\n"), 0)


if __name__ == "__main__":
    unittest.main()
