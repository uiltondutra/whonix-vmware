"""The Gateway's address on VMware NAT.

The Gateway image has eth0 hard-coded to VirtualBox NAT (10.0.2.15, router
10.0.2.2) and no DHCP client, so on VMware NAT it gets no connectivity and
Tor never connects. That one stanza is rewritten to an address on VMware's
NAT subnet, offline."""

from __future__ import annotations

import ipaddress
import itertools
import re
from dataclasses import dataclass
from pathlib import Path

from .common import ConversionError, run
from .guestfs import debugfs_quote, guest_file_kind, guest_image, read_guest_file, write_guest_file

GUEST_INTERFACES = "/etc/network/interfaces.d/30_non-qubes-whonix"


VBOX_NAT_NET = ipaddress.ip_network("10.0.2.0/24")


GUEST_HOST_PART = 15  # same host part as VirtualBox's 10.0.2.15; below VMware's DHCP pool (.128+)


NatPlan = tuple[str, str, str]  # (guest address, netmask, router)


def nat_plan(nat_conf: str, dhcpd_conf: str | None = None, avoid: set[str] | frozenset[str] = frozenset(),
             prefer: str | None = None) -> NatPlan:
    """Guest address, netmask and router for a VMware NAT network, from the
    text of /etc/vmware/vmnetN/nat/nat.conf and (if VMware DHCP is used)
    .../dhcpd/dhcpd.conf. The address is the first free one from .15 up:
    outside the DHCP pool, not reserved, and not in `avoid` (addresses of
    other converted Gateways). `prefer` (this Gateway's previous address) is
    kept if it is still free."""
    ip = re.search(r"^\s*ip\s*=\s*(\S+)", nat_conf, re.M)
    mask = re.search(r"^\s*netmask\s*=\s*(\S+)", nat_conf, re.M)
    if not ip or not mask:
        raise ConversionError("nat.conf has no ip/netmask")
    try:
        router = ipaddress.ip_address(ip.group(1))
        if router.version != 4:
            raise ValueError("not IPv4")
        net = ipaddress.ip_network(f"{router}/{mask.group(1)}", strict=False)
    except ValueError as e:
        raise ConversionError(f"VMware's NAT network ({ip.group(1)}/{mask.group(1)}) is not a usable IPv4 "
                              f"network ({e}); choose the address with --gateway-address") from None
    taken = {router, net.network_address + 1, net.network_address, net.broadcast_address}
    taken |= {ipaddress.ip_address(a) for a in avoid}
    pools = []
    if dhcpd_conf:
        pools = [(ipaddress.ip_address(a), ipaddress.ip_address(b))
                 for a, b in re.findall(r"^\s*range\s+(\S+)\s+(\S+?)\s*;", dhcpd_conf, re.M)]
        taken |= {ipaddress.ip_address(a) for a in re.findall(r"fixed-address\s+(\S+?)\s*;", dhcpd_conf)}

    def free(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return addr in net and addr not in taken and not any(lo <= addr <= hi for lo, hi in pools)

    # Generated one at a time: a large subnet must not be listed in memory.
    preferred = [ipaddress.ip_address(prefer)] if prefer else []
    scan = (net.network_address + i for i in range(GUEST_HOST_PART, net.num_addresses - 1))
    for guest in itertools.chain(preferred, scan):
        if free(guest):
            return str(guest), str(net.netmask), str(router)
    raise ConversionError(f"no free address for the Gateway on VMware's NAT network {net}; "
                          "choose one with --gateway-address and --gateway-router")


def patch_interfaces(text: str, nic_index: int, plan: NatPlan) -> str | None:
    """Rewrite the static stanza of eth<nic_index> if it is VirtualBox's NAT
    config. Returns None, changing nothing, for any other config."""
    address, netmask, router = plan
    lines = text.splitlines(keepends=True)
    out, inside, changed = [], False, False
    for line in lines:
        words = line.split()
        if words and words[0] in ("iface", "auto", "allow-hotplug", "source", "mapping"):
            inside = words[:4] == ["iface", f"eth{nic_index}", "inet", "static"]
        elif inside and len(words) == 2 and words[0] in ("address", "gateway"):
            try:
                value = ipaddress.ip_interface(words[1])
            except ValueError:
                return None
            if value.ip not in VBOX_NAT_NET:
                return None
            indent = line[: len(line) - len(line.lstrip())]
            new = address if words[0] == "address" else router
            if words[0] == "address" and "/" in words[1]:
                new = str(ipaddress.ip_interface(f"{address}/{netmask}"))
            line = f"{indent}{words[0]} {new}\n"
            changed = True
        elif inside and len(words) == 2 and words[0] == "netmask":
            indent = line[: len(line) - len(line.lstrip())]
            line = f"{indent}netmask {netmask}\n"
        out.append(line)
    return "".join(out) if changed else None


def patch_guest_network(raw: Path, nat_nics: list[int], plan: NatPlan, work: Path) -> None:
    """Patch the Gateway's interfaces file inside a raw disk image, or fail."""
    img = guest_image(raw)
    hint = "pass --keep-guest-network to convert without changing it"
    if guest_file_kind(img, GUEST_INTERFACES, follow=True) != "file":
        raise ConversionError(f"{GUEST_INTERFACES} not found in the Gateway, so its address cannot be set "
                              f"for VMware; {hint}")
    text = read_guest_file(img, GUEST_INTERFACES, work)
    new_text = text
    for i in nat_nics:
        new_text = patch_interfaces(new_text, i, plan) or new_text
    if new_text == text:
        raise ConversionError(f"the Gateway's eth0 in {GUEST_INTERFACES} is not VirtualBox's NAT setup "
                              f"(10.0.2.15), so it was not changed; {hint}")
    stat = run(["debugfs", "-R", f"stat {debugfs_quote(GUEST_INTERFACES)}", img]).stdout
    mode = re.search(r"Mode:\s+(\d+)", stat)
    owner = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", stat)
    if not mode or not owner:
        raise ConversionError(f"cannot read owner and mode of {GUEST_INTERFACES}")
    write_guest_file(img, GUEST_INTERFACES, new_text, int(owner.group(1)), int(owner.group(2)),
                     int(mode.group(1), 8), work)


@dataclass
class GatewayNet:
    """Where the Gateway's address comes from: a fixed one (--gateway-address)
    or a free one on VMware's NAT network, described by its config files."""
    fixed: NatPlan | None = None
    nat_conf: str = ""
    dhcpd_conf: str | None = None

    def choose(self, avoid: set[str], prefer: str | None) -> NatPlan:
        """avoid: addresses of other converted Gateways; prefer: this one's
        previous address."""
        if self.fixed is None:
            return nat_plan(self.nat_conf, self.dhcpd_conf, avoid, prefer)
        if self.fixed[0] in avoid:
            raise ConversionError(f"{self.fixed[0]} is already the address of another converted Gateway; "
                                  "two Gateways running at once would conflict. Choose another address")
        return self.fixed
