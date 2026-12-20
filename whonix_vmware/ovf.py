"""The OVA's description (OVF), its network layout and its manifest.

Each Whonix OVA holds two VMs in one VirtualBox OVF. The layout check
refuses anything but Whonix's: one Gateway with a NAT uplink plus the
internal network, one Workstation on that same internal network only. The
manifest (.mf) proves the files are intact; the signature (signature.py)
proves who made them."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import IO

from .common import CHUNK, ConversionError, safe_name


@dataclass
class VM:
    name: str
    cpus: int = 1
    memory_mb: int = 1024
    disks: list[str] = field(default_factory=list)
    # (kind, detail). kind is nat | lan (detail = network name), or for
    # layouts Whonix does not use: unknown (detail = VirtualBox's name for
    # it, e.g. BridgedInterface) | unattached.
    nics: list[tuple[str, str | None]] = field(default_factory=list)
    firmware: str = "bios"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _attr(el: ET.Element, name: str) -> str | None:
    for key, value in el.attrib.items():
        if _local(key) == name:
            return value
    return None


def _descendants(el: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in el.iter() if _local(c.tag) == name]


def _text(el: ET.Element, name: str) -> str | None:
    for c in el:
        if _local(c.tag) == name and c.text is not None:
            return c.text.strip()
    return None


def _memory_mb(quantity: int, units: str | None) -> int:
    units = (units or "MegaBytes").replace(" ", "").lower()
    factors = {"bytes": 1 / 2**20, "byte": 1 / 2**20, "kilobytes": 1 / 1024, "megabytes": 1,
               "gigabytes": 1024, "byte*2^10": 1 / 1024, "byte*2^20": 1, "byte*2^30": 1024}
    if units not in factors:
        raise ConversionError(f"unknown memory unit in OVF: {units!r}")
    mb = int(quantity * factors[units])
    return max(4, (mb + 3) // 4 * 4)  # VMware wants a multiple of 4


# The only attachments Whonix uses. Anything else (bridged, host-only, ...)
# is reported by its VirtualBox name and refused by validate_layout.
_VBOX_ATTACHMENTS = {"NAT": "nat", "InternalNetwork": "lan"}


def _vbox_nics(vm_name: str, system: ET.Element) -> list[tuple[str, str | None]]:
    """The VM's adapters from VirtualBox's own section, the only reliable
    record of which network each one is attached to."""
    machines = _descendants(system, "Machine")
    networks = _descendants(machines[0], "Network") if machines else []
    if not networks:
        raise ConversionError(f"{vm_name}: the OVF has no VirtualBox network section; "
                              "this is not an official Whonix VirtualBox image")
    adapters = [a for a in _descendants(networks[0], "Adapter") if _attr(a, "enabled") == "true"]
    nics: list[tuple[str, str | None]] = []
    for adapter in sorted(adapters, key=lambda a: int(_attr(a, "slot") or 0)):
        # The active attachment is a direct child; DisabledModes holds the rest.
        active = [c for c in adapter if _local(c.tag) != "DisabledModes"]
        if not active:
            # Enabled but not attached. Dropping it would renumber eth0/eth1.
            nics.append(("unattached", None))
            continue
        tag = _local(active[0].tag)
        kind = _VBOX_ATTACHMENTS.get(tag, "unknown")
        nics.append((kind, _attr(active[0], "name") if kind == "lan" else (tag if kind == "unknown" else None)))
    return nics


def parse_ovf(ovf_text: str) -> list[VM]:
    root = ET.fromstring(ovf_text)
    files = {_attr(f, "id"): _attr(f, "href") for f in _descendants(root, "File")}
    disks = {_attr(d, "diskId"): files.get(_attr(d, "fileRef")) for d in _descendants(root, "Disk")}

    vms = []
    for system in _descendants(root, "VirtualSystem"):
        vm = VM(name=safe_name(_attr(system, "id") or "", "VM"))
        for item in _descendants(system, "Item"):
            rtype = _text(item, "ResourceType")
            if rtype == "3":
                vm.cpus = max(1, int(_text(item, "VirtualQuantity") or 1))
            elif rtype == "4":
                vm.memory_mb = _memory_mb(int(_text(item, "VirtualQuantity") or 1024),
                                          _text(item, "AllocationUnits"))
            elif rtype == "17":
                ref = (_text(item, "HostResource") or "").rsplit("/", 1)[-1]
                href = disks.get(ref)
                if not href:
                    raise ConversionError(f"{vm.name}: disk {ref!r} has no file in the OVF")
                vm.disks.append(safe_name(href, "disk file"))

        vm.nics = _vbox_nics(vm.name, system)
        machines = _descendants(system, "Machine")
        for fw in (_descendants(machines[0], "Firmware") if machines else []):
            if (_attr(fw, "type") or "").upper().startswith("EFI"):
                vm.firmware = "efi"
        if not vm.disks:
            raise ConversionError(f"{vm.name}: no disk found in the OVF")
        vms.append(vm)
    if not vms:
        raise ConversionError("no virtual machines found in the OVF")
    return vms


@dataclass
class Layout:
    gateway: VM
    workstation: VM
    internal: str  # internal network name, as in VirtualBox


def _describe(vm: VM) -> str:
    return ", ".join(f"{k}" + (f" '{d}'" if d else "") for k, d in vm.nics) or "no network"


def validate_layout(vms: list[VM]) -> Layout:
    """Accept only Whonix's design: one Gateway with a NAT uplink plus the
    internal network, and one Workstation on that same internal network and
    nothing else. Anything else could route the Workstation around Tor."""
    gateways = [vm for vm in vms if len(vm.nics) == 2 and vm.nics[0] == ("nat", None) and vm.nics[1][0] == "lan"]
    workstations = [vm for vm in vms if len(vm.nics) == 1 and vm.nics[0][0] == "lan"]
    if len(vms) != 2 or len(gateways) != 1 or len(workstations) != 1:
        found = "; ".join(f"{vm.name}: {_describe(vm)}" for vm in vms)
        raise ConversionError("unexpected network layout. Expected one Gateway (NAT + internal network) and one "
                              f"Workstation (internal network only). Found: {found}")
    gw, ws = gateways[0], workstations[0]
    if gw.nics[1][1] != ws.nics[0][1] or not ws.nics[0][1]:
        raise ConversionError(f"Gateway and Workstation are on different internal networks "
                              f"({gw.nics[1][1]!r} and {ws.nics[0][1]!r})")
    return Layout(gw, ws, ws.nics[0][1])


Manifest = dict[str, tuple[str, str]]


def parse_manifest(text: str) -> Manifest:
    entries: Manifest = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(SHA1|SHA256|SHA512)\s*\((.+)\)\s*=\s*([0-9a-fA-F]+)\s*$", line)
        if m:
            if m.group(2) in entries:
                raise ConversionError(f"manifest lists {m.group(2)} more than once")
            entries[m.group(2)] = (m.group(1).lower(), m.group(3).lower())
    return entries


def copy_verified(name: str, src: IO[bytes], manifest: Manifest, dst: IO[bytes] | None = None) -> None:
    """Stream src (into dst, if given), checking it against the manifest.
    Every file must be listed."""
    if name not in manifest:
        raise ConversionError(f"{name} is not listed in the OVA manifest, so it cannot be verified")
    algo, expected = manifest[name]
    digest = hashlib.new(algo)
    while chunk := src.read(CHUNK):
        digest.update(chunk)
        if dst is not None:
            dst.write(chunk)
    if digest.hexdigest() != expected:
        raise ConversionError(f"{name}: {algo.upper()} does not match the OVA manifest")
