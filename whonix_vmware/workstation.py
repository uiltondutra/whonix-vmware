"""The Workstation check: its network leads only to the Gateway.

Fixed addresses on Whonix's internal network, the Gateway as its only
route, no DHCP and no IPv6 autoconfiguration. That is a second layer under
the LAN segment: if an adapter were ever attached to NAT or a bridge by
mistake, a fixed internal address routes nowhere, while DHCP would put the
Workstation on the internet. Official images are set up this way; anything
else is refused."""

from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
import re
from pathlib import Path

from .guestfs import guest_file_kind, guest_files, guest_glob, guest_link_target, list_guest_dir, read_guest_file
from .syntax import whole_line_config

WS_GATEWAY4 = ipaddress.ip_address("10.152.152.10")


WS_GATEWAY6 = ipaddress.ip_address("fd19:c33d:88bc::10")


WS_NET4 = ipaddress.ip_network("10.152.128.0/18")  # netmask 255.255.192.0


WS_NET6 = ipaddress.ip_network("fd19:c33d:88bc::/96")


_IFACE_HOOKS = {"up", "pre-up", "post-up", "down", "pre-down", "post-down"}


_IFACE_OPTIONS = {"address", "netmask", "gateway"}


WS_PREFIX = {"inet": 18, "inet6": 96}  # 255.255.192.0 and /96, as upstream


# Programs that could give the Workstation an address some other way.
WS_NETWORK_PROGRAMS = ("/usr/sbin/dhclient", "/usr/sbin/dhcpcd", "/usr/sbin/udhcpc", "/usr/bin/udhcpc",
                       "/usr/sbin/NetworkManager", "/usr/sbin/connmand", "/usr/sbin/netplan",
                       "/usr/sbin/wicd", "/usr/sbin/pump")


WS_NETWORK_CONFIG = ("/etc/NetworkManager", "/etc/connman", "/etc/netplan")


WS_NETWORK_PACKAGES = {"isc-dhcp-client", "dhcpcd", "dhcpcd-base", "dhcpcd5", "udhcpc", "network-manager",
                       "connman", "netplan.io", "wicd", "pump"}


# systemd-sysctl's folders, highest priority first: a file replaces any
# file of the same name in a later folder.
SYSCTL_DIRS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d")


def _stanza_problems(name: str, family: str, opts: list[tuple[str, str, str]]) -> list[str]:
    """A static eth0 stanza must have exactly an address on Whonix's internal
    network, the upstream prefix, and the Gateway as next hop."""
    problems = []
    gateway_want, net = (WS_GATEWAY4, WS_NET4) if family == "inet" else (WS_GATEWAY6, WS_NET6)
    where = f"iface {name} {family} static"
    seen: dict[str, str] = {}
    for key, value, at in opts:
        if key in seen:
            problems.append(f"{at} ({key} given twice in {where})")
        seen[key] = value
    if "address" not in seen or "gateway" not in seen:
        return problems + [f"{where} needs both an address and the gateway {gateway_want}"]
    try:
        iface = ipaddress.ip_interface(seen["address"])
        gateway = ipaddress.ip_address(seen["gateway"])
    except ValueError:
        return problems + [f"{where}: not an address ({seen['address']} / {seen['gateway']})"]
    if iface.version != (4 if family == "inet" else 6) or gateway.version != iface.version:
        return problems + [f"{where}: wrong address family"]
    prefixes = []
    if "/" in seen["address"]:
        prefixes.append(iface.network.prefixlen)
    if "netmask" in seen:
        try:
            prefixes.append(ipaddress.ip_network(f"{iface.ip}/{seen['netmask']}", strict=False).prefixlen)
        except ValueError:
            problems.append(f"{where}: bad netmask {seen['netmask']}")
    if not prefixes or set(prefixes) != {WS_PREFIX[family]}:
        problems.append(f"{where}: the prefix must be /{WS_PREFIX[family]} (found "
                        f"{', '.join(f'/{n}' for n in prefixes) or 'none'})")
    if iface.ip not in net or iface.ip == gateway_want:
        problems.append(f"{where}: {iface.ip} is not a Workstation address on Whonix's internal network {net}")
    if gateway != gateway_want:
        problems.append(f"{where}: the next hop must be the Gateway, {gateway_want} (found {gateway})")
    return problems


def interfaces_problems(files: dict[str, str]) -> list[str]:
    """Problems in ifupdown configuration ({path: text}, already including
    every sourced file). Only the loopback, exactly one complete fixed IPv4
    stanza for eth0 and at most one fixed IPv6 stanza for eth0 are allowed,
    with nothing in them but address, netmask and gateway."""
    problems: list[str] = []
    stanzas: list[tuple[str, str, str, list[tuple[str, str, str]]]] = []
    current: list[tuple[str, str, str]] | None = None
    for path, text in files.items():
        for line in whole_line_config(text):
            words = line.split()
            key, value = words[0], " ".join(words[1:])
            at = f"{path}: {line}"
            if key == "iface":
                if len(words) < 4:
                    problems.append(f"{at} (incomplete)")
                    current = None
                    continue
                current = []
                stanzas.append((words[1], words[2], words[3], current))
                if len(words) > 4:
                    problems.append(f"{at} (unexpected words after the method)")
            elif key in ("auto", "no-auto-down", "no-scripts") or key.startswith("allow-"):
                continue
            elif key in ("source", "source-directory"):
                current = None
            elif key in ("mapping", "rename"):
                problems.append(f"{at} (not used by Whonix; it can change interfaces at runtime)")
                current = None
            elif current is None:
                problems.append(f"{at} (outside an interface)")
            elif key in _IFACE_HOOKS:
                problems.append(f"{at} (interface commands can change routes)")
            else:
                current.append((key, value, at))

    counts: dict[tuple[str, str], int] = {}
    for name, family, method, opts in stanzas:
        counts[name, family] = counts.get((name, family), 0) + 1
        where = f"iface {name} {family} {method}"
        if name == "lo" and family == "inet" and method == "loopback":
            problems += [f"{at} (no options expected for the loopback)" for _k, _v, at in opts]
            continue
        if name != "eth0" or family not in WS_PREFIX:
            problems.append(f"{where} (the Workstation has only eth0, connected to the Gateway)")
            continue
        if method != "static":
            problems.append(f"{where} (only fixed addresses are allowed)")
            continue
        for _key, _value, at in opts:
            if _key not in _IFACE_OPTIONS:
                problems.append(f"{at} (only address, netmask and gateway are expected)")
        problems += _stanza_problems(name, family, [o for o in opts if o[0] in _IFACE_OPTIONS])
    for (name, family), n in counts.items():
        if n > 1:
            problems.append(f"iface {name} {family} appears {n} times")
    if not any(n == "eth0" and f == "inet" and m == "static" for n, f, m, _o in stanzas):
        problems.append("no fixed IPv4 address for eth0 (expected 'iface eth0 inet static' with "
                        f"gateway {WS_GATEWAY4})")
    return problems


def _sysctl_order(files: dict[str, str]) -> list[tuple[str, str]]:
    """The files systemd-sysctl applies, in order: by file name, each name
    taken from the highest-priority folder."""
    chosen: dict[str, tuple[int, str]] = {}
    for path in files:
        folder, name = posixpath.split(path)
        rank = SYSCTL_DIRS.index(folder) if folder in SYSCTL_DIRS else len(SYSCTL_DIRS)
        if name not in chosen or rank < chosen[name][0]:
            chosen[name] = (rank, path)
    return [(chosen[n][1], files[chosen[n][1]]) for n in sorted(chosen)]


def _sysctl_value(ordered: list[tuple[str, str]], key: str) -> tuple[str | None, str]:
    """The value key ends up with, and where it was set, as systemd-sysctl
    decides: a key that is set explicitly anywhere is never set by a
    wildcard, and neither is one a "-key" line excludes; otherwise the
    lexicographically latest file wins."""
    lines = [(path, ln) for path, text in ordered for ln in whole_line_config(text, ("#", ";"), join=False)]
    norm = lambda k: k.strip().lstrip("-").replace("/", ".")  # noqa: E731
    assignments = [(path, ln, norm(ln.partition("=")[0]), ln.partition("=")[2].strip())
                   for path, ln in lines if "=" in ln]
    explicit = [(path, ln, v) for path, ln, pattern, v in assignments if pattern == key]
    if explicit:
        path, ln, v = explicit[-1]
        return v, f"{path}: {ln}"
    if any(fnmatch.fnmatchcase(key, norm(ln)) for _p, ln in lines if ln.startswith("-") and "=" not in ln):
        return None, ""
    value, where = None, ""
    for path, ln, pattern, v in assignments:
        if any(c in pattern for c in "*?[") and fnmatch.fnmatchcase(key, pattern):
            value, where = v, f"{path}: {ln}"
    return value, where


def ipv6_autoconf_problems(files: dict[str, str], sysctl_conf: str | None = None) -> list[str]:
    """sysctl settings ({path: text}) as systemd-sysctl applies them: IPv6
    router advertisements must end up off for eth0 and for interfaces that
    appear later (default), and must not be turned on for all. With
    sysctl_conf (/etc/sysctl.conf, which another tool may apply last), the
    result must hold both with and without it."""
    problems = []
    ordered = _sysctl_order(files)
    variants = [ordered] + ([[*ordered, ("/etc/sysctl.conf", sysctl_conf)]] if sysctl_conf is not None else [])
    for variant in variants:
        for iface in ("eth0", "default", "all"):
            value, where = _sysctl_value(variant, f"net.ipv6.conf.{iface}.accept_ra")
            if value not in (None, "0") or (value is None and iface != "all"):
                msg = (f"{where} (IPv6 router advertisements on)" if value is not None else
                       f"IPv6 router advertisements are not turned off for {iface} "
                       "(expected net.ipv6.conf.*.accept_ra=0)")
                if msg not in problems:
                    problems.append(msg)
    return problems


def _sysctl_files(img: str, work: Path, problems: list[str]) -> dict[str, str]:
    """sysctl.d files; a symlink to /dev/null masks a file (empty)."""
    files = {}
    for folder in SYSCTL_DIRS:
        for name, kind in sorted((list_guest_dir(img, folder) or {}).items()):
            if not name.endswith(".conf"):
                continue
            path = f"{folder}/{name}"
            if kind == "link" and guest_link_target(img, path) == "/dev/null":
                files[path] = ""
            elif guest_file_kind(img, path, follow=True) == "file":
                files[path] = read_guest_file(img, path, work)
            else:
                problems.append(f"{path} cannot be checked")
    return files


def workstation_network_problems(img: str, work: Path) -> list[str]:
    problems: list[str] = []
    if guest_file_kind(img, "/etc/network/interfaces", follow=True) != "file":
        return ["no /etc/network/interfaces: not a Whonix-Workstation image"]
    # ifupdown configuration, with everything it sources, read the way
    # ifupdown reads it (the same reader as the stanza check).
    queue, files = ["/etc/network/interfaces"], {}
    while queue:
        path = queue.pop(0)
        if path in files:
            continue
        files[path] = read_guest_file(img, path, work)
        for line in whole_line_config(files[path]):
            key, *targets = line.split()
            if key not in ("source", "source-directory"):
                continue
            for target in targets:
                if any(c in target for c in "$`~(){}\\\"'"):
                    problems.append(f"{path}: {line} ({target} cannot be resolved offline)")
                    continue
                # Relative to the folder of the file that sources it; ".." is
                # left for guest_glob to apply after resolving symlinks.
                target = posixpath.join(posixpath.dirname(path), target)
                found = guest_glob(img, target)
                if not found and not any(c in target for c in "*?["):
                    problems.append(f"{path}: {line} ({target} cannot be resolved)")
                for hit in found:
                    kind = guest_file_kind(img, hit, follow=True)
                    if key == "source" and kind == "file":
                        queue.append(hit)
                    elif key == "source-directory" and kind == "dir":
                        queue += [f for f in guest_files(img, hit, "*", problems)
                                  if re.fullmatch(r"[A-Za-z0-9_-]+", f.rsplit("/", 1)[1])]
                    else:
                        problems.append(f"{path}: {line} ({hit} is a {kind}, which cannot be checked)")
    problems += interfaces_problems(files)

    # Nothing else that could hand out an address.
    for path in WS_NETWORK_PROGRAMS:
        if guest_file_kind(img, path) is not None:
            problems.append(f"{path} is installed (it could get an address some other way)")
    for folder in WS_NETWORK_CONFIG:
        if list_guest_dir(img, folder):
            problems.append(f"{folder} exists (another network manager is set up)")
    for name, kind in sorted((list_guest_dir(img, "/etc/systemd/system") or {}).items()):
        if kind == "dir" and name.endswith(".wants") and \
                "systemd-networkd.service" in (list_guest_dir(img, f"/etc/systemd/system/{name}") or {}):
            problems.append(f"systemd-networkd is enabled ({name})")
    if guest_file_kind(img, "/var/lib/dpkg/status", follow=True) == "file":
        status = read_guest_file(img, "/var/lib/dpkg/status", work)
        for stanza in status.split("\n\n"):
            pkg = re.search(r"^Package: (\S+)$", stanza, re.M)
            state = re.search(r"^Status: (.+)$", stanza, re.M)
            if pkg and state and pkg.group(1) in WS_NETWORK_PACKAGES and state.group(1).endswith(" installed"):
                problems.append(f"package {pkg.group(1)} is installed")

    sysctl_conf = (read_guest_file(img, "/etc/sysctl.conf", work)
                   if guest_file_kind(img, "/etc/sysctl.conf", follow=True) == "file" else None)
    problems += ipv6_autoconf_problems(_sysctl_files(img, work, problems), sysctl_conf)
    return problems
