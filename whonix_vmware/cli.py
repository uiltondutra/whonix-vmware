"""The command line: options, required tools, and VMware's NAT settings."""

from __future__ import annotations

import argparse
import ipaddress
import shutil
import sys
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path

from .common import ConversionError
from .convert import convert_ova, lock_output
from .desktop import GUEST_DESKTOP_SETUP_PATH, desktop_setup_script
from .guestnet import GatewayNet, NatPlan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Convert Whonix VirtualBox OVA images to VMware Workstation VMs.")
    p.add_argument("ova", nargs="+", type=Path, help="Whonix .ova file(s)")
    p.add_argument("-o", "--output", type=Path, default=Path("vmware"),
                   help="output folder (default: ./vmware)")
    p.add_argument("--force", action="store_true", help="replace VMs that already exist in the output")
    p.add_argument("--desktop-integration", action="store_true",
                   help="EXPERIMENTAL. Workstation VMs with a desktop (LXQt) only: put the command "
                        f"{GUEST_DESKTOP_SETUP_PATH} in the guest. Run it once from the sysmaint session for "
                        "screen resizing and the VMware power button. VMware's clipboard sharing is allowed, "
                        "but host-guest copy and paste does not work in Whonix 18's Wayland session")
    p.add_argument("--hw-version", type=int, default=21,
                   help="VMware virtual hardware version (default: 21, Workstation 17.5+)")
    p.add_argument("--gateway-address", metavar="ADDR/PREFIX",
                   help="give the Gateway's eth0 this static address instead of a free one on VMware "
                        "Workstation's NAT network, e.g. 192.168.223.20/24")
    p.add_argument("--gateway-router", metavar="IP", help="router for --gateway-address")
    p.add_argument("--keep-guest-network", action="store_true",
                   help="do not rewrite the Gateway's eth0 address for VMware NAT (it stays on "
                        "VirtualBox's 10.0.2.15, so Tor cannot connect until you change it yourself)")
    p.add_argument("--signing-key", type=Path, metavar="FILE",
                   help="Whonix signing key file (default: derivative.asc next to the image)")
    p.add_argument("--skip-signature-check", action="store_true",
                   help="do not check the image's OpenPGP signature (not recommended)")
    p.add_argument("--vmware-config-dir", type=Path, default=Path("/etc/vmware"), help=argparse.SUPPRESS)
    return p


def require_tools(write_guest: bool) -> None:
    """qemu-img converts every disk; sfdisk and debugfs read the guests
    (both VMs are always checked); e2fsck checks a guest disk after a write
    (the Gateway's address, desktop integration)."""
    needed = ("qemu-img", "sfdisk", "debugfs", *(("e2fsck",) if write_guest else ()))
    if missing := [t for t in needed if not shutil.which(t)]:
        raise ConversionError(f"need {', '.join(missing)} (see the README: What you need)")


def _host_nat(cfg_dir: Path) -> GatewayNet:
    conf = cfg_dir / "vmnet8" / "nat" / "nat.conf"
    if not conf.is_file():
        raise ConversionError(f"{conf} not found: cannot learn VMware's NAT subnet "
                              "(is VMware Workstation installed? or pass --keep-guest-network)")
    dhcpd = cfg_dir / "vmnet8" / "dhcpd" / "dhcpd.conf"
    net = GatewayNet(nat_conf=conf.read_text(), dhcpd_conf=dhcpd.read_text() if dhcpd.is_file() else None)
    net.choose(set(), None)  # fail early if the network has no free address
    return net


def plan_from_args(args: argparse.Namespace) -> NatPlan | None:
    if not args.gateway_address and not args.gateway_router:
        return None
    if not (args.gateway_address and args.gateway_router):
        raise ConversionError("--gateway-address and --gateway-router go together")
    try:
        iface = ipaddress.ip_interface(args.gateway_address)
        router = ipaddress.ip_address(args.gateway_router)
    except ValueError as e:
        raise ConversionError(str(e)) from None
    if iface.version != 4 or "/" not in args.gateway_address:
        raise ConversionError("--gateway-address must be IPv4 with a prefix, e.g. 192.168.223.20/24")
    if router not in iface.network or router == iface.ip:
        raise ConversionError(f"router {router} must be another address on {iface.network}")
    return str(iface.ip), str(iface.netmask), str(router)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        require_tools(write_guest=not args.keep_guest_network or args.desktop_integration)
        if args.desktop_integration:
            desktop_setup_script()  # stop before converting anything if it is missing
        gateway_net = None
        if not args.keep_guest_network:
            fixed = plan_from_args(args)
            gateway_net = GatewayNet(fixed=fixed) if fixed else _host_nat(args.vmware_config_dir)
        # The lock file and its folder are never removed, not even after a
        # failure: unlinking a held lock file would let another run lock a
        # new file at the same path while this one still holds the old one.
        lock = lock_output(args.output)
        try:
            for ova in args.ova:
                convert_ova(ova, args.output, args, gateway_net)
        finally:
            lock.close()
    except (ConversionError, OSError, tarfile.TarError, ET.ParseError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print("Done. Open the .vmx files in VMware Workstation (File > Open). "
          "Start the Gateway before the Workstation.")
    if args.desktop_integration:
        print("Desktop integration (experimental): start the Gateway, boot the Workstation into its sysmaint "
              f"session and run: sudo {GUEST_DESKTOP_SETUP_PATH}")
    return 0
