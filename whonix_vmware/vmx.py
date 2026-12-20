"""The VMware machine files (.vmx), with the Whonix VMware page's hardening.

The internal network becomes a VMware LAN segment, a virtual switch with no
host adapter whose membership VMware controls; each converted pair gets its
own random segment. The NIC order is kept, so the Gateway's eth0 is NAT and
eth1 is internal."""

from __future__ import annotations

import secrets

from .common import ConversionError
from .ovf import VM


def _format_pvn(b: bytes) -> str:
    h = [f"{x:02x}" for x in b]
    return " ".join(h[:8]) + "-" + " ".join(h[8:])


def random_pvn_id() -> str:
    """A fresh LAN segment id, so each converted pair gets its own segment."""
    return _format_pvn(bytes([0x52]) + secrets.token_bytes(15))


# PCI slots VMware itself gives ethernet0..3 (one per pcieRootPort bridge).
# Pinning them keeps the kernel's eth0/eth1 order equal to ethernet0/1.
NIC_PCI_SLOTS = [160, 192, 224, 256]


GUEST_OS = "debian12-64"  # Whonix 18 is based on Debian 13; VMware's closest stable id


NIC_TYPE = "e1000e"  # works with the guest's stock drivers


def is_workstation(vm: VM) -> bool:
    """A Workstation has no uplink of its own: only the internal network."""
    return bool(vm.nics) and all(kind == "lan" for kind, _ in vm.nics)


def render_vmx(vm: VM, disk_files: list[str], hw_version: int, lan_pvn: str, desktop: bool = False) -> str:
    if desktop and not is_workstation(vm):
        raise ConversionError(f"{vm.name}: desktop integration is only for Workstation VMs")
    if len(vm.nics) > len(NIC_PCI_SLOTS):
        raise ConversionError(f"{vm.name}: more than {len(NIC_PCI_SLOTS)} NICs is not supported")
    lines = {
        ".encoding": "UTF-8",
        "config.version": "8",
        "virtualHW.version": str(hw_version),
        "displayName": vm.name,
        "guestOS": GUEST_OS,
        "firmware": vm.firmware,
        "nvram": f"{vm.name}.nvram",
        "numvcpus": str(vm.cpus),
        "cpuid.coresPerSocket": "1",
        "memsize": str(vm.memory_mb),
        "pciBridge0.present": "TRUE",
        "hpet0.present": "TRUE",
        "sata0.present": "TRUE",
        "floppy0.present": "FALSE",
        "usb.present": "FALSE",
        "ehci.present": "FALSE",
        "usb_xhci.present": "FALSE",
        "sound.present": "FALSE",
        "serial0.present": "FALSE",
        "parallel0.present": "FALSE",
        "printer.present": "FALSE",
        "vmci0.present": "FALSE",
        "mks.enable3d": "FALSE",
        # The wiki: do not install VMware Tools / open-vm-tools (they leak
        # information to the host). Stop VMware from offering them.
        "tools.remindInstall": "FALSE",
        "tools.upgrade.policy": "manual",
        "isolation.tools.autoInstall.disable": "TRUE",
        # Whonix keeps time with sdwdate: never let the host set the clock.
        "tools.syncTime": "FALSE",
        "time.synchronize.continue": "FALSE",
        "time.synchronize.restore": "FALSE",
        "time.synchronize.resume.disk": "FALSE",
        "time.synchronize.shrink": "FALSE",
        "time.synchronize.tools.startup": "FALSE",
        "time.synchronize.tools.enable": "FALSE",
        "time.synchronize.resume.host": "FALSE",
        # The wiki: VMware does not give the VM a UTC clock by default, and
        # Tor may fail to connect without one. Offset 0 = RTC runs on UTC.
        "rtc.diffFromUTC": "0",
        # No host <-> guest data channels.
        # Clipboard only with --desktop-integration, and only on a Workstation.
        "isolation.tools.copy.disable": "FALSE" if desktop else "TRUE",
        "isolation.tools.paste.disable": "FALSE" if desktop else "TRUE",
        "isolation.tools.dnd.disable": "TRUE",
        "isolation.tools.hgfs.disable": "TRUE",
        "isolation.tools.setGUIOptions.enable": "FALSE",
        "sharedFolder.maxNum": "0",
        # Do not let the guest query facts about the host.
        "tools.guestlib.enableHostInfo": "FALSE",
        # VMware Tools may run guest scripts on power events; never ask it to.
        "toolScripts.afterPowerOn": "FALSE",
        "toolScripts.afterResume": "FALSE",
        "toolScripts.beforeSuspend": "FALSE",
        "toolScripts.beforePowerOff": "FALSE",
    }
    if desktop:
        lines["svga.vramSize"] = str(128 * 2**20)  # room for large auto-fit resolutions
    for n in range(4, 8):
        lines[f"pciBridge{n}.present"] = "TRUE"
        lines[f"pciBridge{n}.virtualDev"] = "pcieRootPort"
        lines[f"pciBridge{n}.functions"] = "8"
    for i, disk in enumerate(disk_files):
        lines[f"sata0:{i}.present"] = "TRUE"
        lines[f"sata0:{i}.fileName"] = disk
    for i, (kind, _) in enumerate(vm.nics):
        p = f"ethernet{i}"
        lines[f"{p}.present"] = "TRUE"
        lines[f"{p}.virtualDev"] = NIC_TYPE
        lines[f"{p}.addressType"] = "generated"
        lines[f"{p}.pciSlotNumber"] = str(NIC_PCI_SLOTS[i])
        if kind == "lan":
            if not lan_pvn:
                raise ConversionError(f"{vm.name}: no LAN segment id for the internal network")
            lines[f"{p}.connectionType"] = "pvn"
            lines[f"{p}.pvnID"] = lan_pvn
        elif kind == "nat":
            lines[f"{p}.connectionType"] = "nat"
        else:
            raise ConversionError(f"{vm.name}: network attachment {kind!r} is not allowed")
    return "".join(f'{k} = "{v}"\n' for k, v in lines.items())
