"""Shared test data and helpers: a small Whonix-like OVF, tiny ext4 disk
images, throwaway signing keys."""

import atexit
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Conversions write VMware's preferences in the home folder: never let a test
# reach the real one.
_HOME = tempfile.mkdtemp(prefix="whonix-vmware-home-")
os.environ["HOME"] = _HOME
atexit.register(shutil.rmtree, _HOME, True)

from whonix_vmware import (  # noqa: E402
    convert,  # noqa: E402
    desktop,  # noqa: E402
    guestnet,  # noqa: E402
)

TOOLS = ["qemu-img", "sfdisk", "mkfs.ext4", "debugfs", "e2fsck", "gpg"]


# The desktop setup script, and the tools.conf and drop-in it requires.
SETUP = desktop.desktop_setup_script()


def _heredoc(name: str) -> str:
    return re.search(rf"^{name}=\$\(cat <<'EOF'\n(.*?)\nEOF\n\)", SETUP, re.M | re.S).group(1) + "\n"


TOOLS_CONF = _heredoc("EXPECTED_CONF")


DROPIN = _heredoc("EXPECTED_DROPIN")


OVF = """<?xml version="1.0"?>
<Envelope ovf:version="1.0" xmlns="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
  xmlns:vbox="http://www.virtualbox.org/ovf/machine">
  <References>
    <File ovf:id="file1" ovf:href="Whonix-Gateway-T-disk001.vmdk"/>
    <File ovf:id="file2" ovf:href="Whonix-Workstation-T-disk002.vmdk"/>
  </References>
  <DiskSection>
    <Disk ovf:diskId="vmdisk1" ovf:fileRef="file1"/>
    <Disk ovf:diskId="vmdisk2" ovf:fileRef="file2"/>
  </DiskSection>
  <VirtualSystemCollection>
    <VirtualSystem ovf:id="Whonix-Gateway-T">
      <VirtualHardwareSection>
        <Item><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>3</rasd:VirtualQuantity></Item>
        <Item><rasd:AllocationUnits>MegaBytes</rasd:AllocationUnits>
              <rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>770</rasd:VirtualQuantity></Item>
        <Item><rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource><rasd:ResourceType>17</rasd:ResourceType></Item>
        <Item><rasd:Connection>NAT</rasd:Connection><rasd:ResourceType>10</rasd:ResourceType></Item>
        <Item><rasd:Connection>Internal</rasd:Connection><rasd:ResourceType>10</rasd:ResourceType></Item>
      </VirtualHardwareSection>
      <vbox:Machine name="Whonix-Gateway-T">
        <Hardware>
          <Firmware/>
          <Network>
            <Adapter slot="0" enabled="true">
              <DisabledModes><InternalNetwork name="intnet"/></DisabledModes>
              <NAT/>
            </Adapter>
            <Adapter slot="1" enabled="true">
              <DisabledModes><NAT/></DisabledModes>
              <InternalNetwork name="Whonix"/>
            </Adapter>
            <Adapter slot="2" enabled="false"><NAT/></Adapter>
          </Network>
        </Hardware>
      </vbox:Machine>
    </VirtualSystem>
    <VirtualSystem ovf:id="Whonix-Workstation-T">
      <VirtualHardwareSection>
        <Item><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>2</rasd:VirtualQuantity></Item>
        <Item><rasd:AllocationUnits>byte * 2^30</rasd:AllocationUnits>
              <rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>2</rasd:VirtualQuantity></Item>
        <Item><rasd:HostResource>ovf:/disk/vmdisk2</rasd:HostResource><rasd:ResourceType>17</rasd:ResourceType></Item>
        <Item><rasd:Connection>Internal</rasd:Connection><rasd:ResourceType>10</rasd:ResourceType></Item>
      </VirtualHardwareSection>
      <vbox:Machine name="Whonix-Workstation-T">
        <Hardware>
          <Firmware type="EFI"/>
          <Network>
            <Adapter slot="0" enabled="true"><InternalNetwork name="Whonix"/></Adapter>
          </Network>
        </Hardware>
      </vbox:Machine>
    </VirtualSystem>
  </VirtualSystemCollection>
</Envelope>
"""


PVN = "52 00 11 22 33 44 55 66-77 88 99 aa bb cc dd ee"


def in_vm(ovf: str, vm: str, old: str, new: str) -> str:
    """Replace text inside one VirtualSystem of the OVF fixture only."""
    start = ovf.index(f'<VirtualSystem ovf:id="{vm}">')
    end = ovf.index("</VirtualSystem>", start)
    part = ovf[start:end]
    assert old in part, old
    return ovf[:start] + part.replace(old, new) + ovf[end:]


INTERFACES = """# comment
auto lo
iface lo inet loopback
auto eth0
iface eth0 inet static
        address 10.0.2.15
        netmask 255.255.255.0
        gateway 10.0.2.2
iface eth0 inet6 auto
auto eth1
iface eth1 inet static
       address 10.152.152.10
       netmask 255.255.192.0
"""


NAT_CONF = """# VMware NAT configuration file
[host]
# NAT gateway address
ip = 192.168.223.2
netmask = 255.255.255.0
device = /dev/vmnet8
"""


DHCPD_CONF = """subnet 192.168.223.0 netmask 255.255.255.0 {
	range 192.168.223.128 192.168.223.254;
	option routers 192.168.223.2;
}
host vmnet8 {
	hardware ethernet 00:50:56:C0:00:08;
	fixed-address 192.168.223.1;
}
"""


def guest_files(role: str, changes: dict | None = None) -> dict:
    """A working Gateway or Workstation's files, with changes merged in (a
    None value removes a file)."""
    base = ({guestnet.GUEST_INTERFACES.lstrip("/"): INTERFACES, **GATEWAY_TOR} if role == "gateway" else
            {"etc/hostname": "host\n", "usr/local/sbin/.keep": "", "usr/local/bin/.keep": "", **WORKSTATION_NET})
    base["etc/systemcheck.d/30_default.conf"] = 'systemcheck_skip_functions=""\n'  # as in the real images
    merged = {**base, **(changes or {})}
    return {k: v for k, v in merged.items() if v is not None}


def make_gpt_ext4_raw(raw: Path, files: dict[str, str], tmp: Path) -> str:
    """A tiny GPT disk with one ext4 root partition; returns its root
    filesystem as debugfs addresses it."""
    root = tmp / f"{raw.stem}-root"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, Link):
            (root / rel).unlink(missing_ok=True)
            (root / rel).symlink_to(text)
        else:
            (root / rel).write_text(text)
    root.mkdir(exist_ok=True)
    with open(raw, "wb") as f:
        f.truncate(64 * 2**20)
    table = "label: gpt\nstart=2048, type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709\n"
    # --no-tell-kernel: this is an image file, and telling the kernel costs
    # a quarter second a disk. The bytes written are the same.
    subprocess.run(["sfdisk", "-q", "--no-tell-kernel", str(raw)], input=table,
                   text=True, check=True, capture_output=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-E", f"offset={2048 * 512}", "-d", str(root), str(raw), "60M"],
                   check=True, capture_output=True)
    return f"{raw}?offset={2048 * 512}"


def make_gpt_ext4_vmdk(path: Path, files: dict[str, str], tmp: Path) -> None:
    """The same disk, as a streamOptimized vmdk."""
    raw = tmp / f"{path.stem}.raw"
    make_gpt_ext4_raw(raw, files, tmp)
    subprocess.run(["qemu-img", "convert", "-q", "-f", "raw", "-O", "vmdk", "-o", "subformat=streamOptimized",
                    str(raw), str(path)], check=True)


def read_guest_file(vmdk: Path, guest_path: str, tmp: Path) -> str:
    raw = tmp / "check.raw"
    subprocess.run(["qemu-img", "convert", "-q", "-O", "raw", str(vmdk), str(raw)], check=True)
    out = tmp / "check.out"
    out.unlink(missing_ok=True)  # never read an earlier file when this one is missing
    subprocess.run(["debugfs", "-R", f'dump "{guest_path}" "{out}"', f"{raw}?offset={2048 * 512}"],
                   check=True, capture_output=True)
    return out.read_text()


def guest_stat(vmdk: Path, guest_path: str, tmp: Path) -> str:
    raw = tmp / "stat.raw"
    subprocess.run(["qemu-img", "convert", "-q", "-O", "raw", str(vmdk), str(raw)], check=True)
    return subprocess.run(["debugfs", "-R", f"stat {guest_path}", f"{raw}?offset={2048 * 512}"],
                          check=True, capture_output=True, text=True).stdout


def make_signing_key(home: Path, name: str) -> tuple[str, Path]:
    """A throwaway OpenPGP key; returns its fingerprint and public key file."""
    home.mkdir(mode=0o700)
    run = {"check": True, "capture_output": True}
    subprocess.run(["gpg", "--batch", "--homedir", str(home), "--passphrase", "", "--quick-gen-key",
                    f"{name} <{name.lower()}@example.invalid>", "ed25519", "sign", "never"], **run)
    out = subprocess.run(["gpg", "--batch", "--homedir", str(home), "--with-colons", "--list-keys"],
                         text=True, **run).stdout
    fpr = re.search(r"^fpr:+([0-9A-F]{40}):", out, re.M).group(1)
    pub = home.parent / f"{name}.asc"
    pub.write_bytes(subprocess.run(["gpg", "--batch", "--homedir", str(home), "--armor", "--export", fpr],
                                   **run).stdout)
    return fpr, pub


def sign(home: Path, path: Path, notation: str | None = None) -> None:
    """Detached signature with a file@name notation; notation="" leaves it out."""
    note = [] if notation == "" else ["--sig-notation", f"file@name={notation or path.name}"]
    subprocess.run(["gpg", "--batch", "--homedir", str(home), "--pinentry-mode", "loopback", "--passphrase", "",
                    *note, "--armor", "--yes", "--output", f"{path}.asc", "--detach-sign", str(path)],
                   check=True, capture_output=True)


def listing(folder: Path) -> list[str]:
    """Folder contents, without the converter's own lock file."""
    return sorted(p.name for p in folder.iterdir() if p.name != convert.LOCK_FILE)


class Link(str):
    """A symlink to this target, in a test disk's file list."""


# A Workstation network setup like the real Whonix 18 images: fixed
# addresses, the Gateway as its only route, no DHCP, no IPv6 autoconfiguration.
WS_INTERFACES = """auto lo
iface lo inet loopback
auto eth0
iface eth0 inet static
       address 10.152.152.11
       netmask 255.255.192.0
       gateway 10.152.152.10
#auto eth0
#iface eth0 inet dhcp
iface eth0 inet6 static
       address fd19:c33d:88bc::11
       gateway fd19:c33d:88bc::10
       netmask 96
"""


WORKSTATION_NET = {
    "etc/network/interfaces": "# interfaces(5)\nsource /etc/network/interfaces.d/*\n",
    "etc/network/interfaces.d/30_non-qubes-whonix": WS_INTERFACES,
    "usr/lib/sysctl.d/990-security-misc.conf": "net.ipv6.conf.*.accept_ra=0\n",
    "etc/systemd/system/multi-user.target.wants/networking.service": "[Unit]\n",
}


# A client-only Gateway, laid out like the real Whonix 18 images.
GATEWAY_TOR = {
    "etc/tor/torrc": Link("torrc.anondist"),  # a symlink, as in the real images
    "etc/tor/torrc.anondist": "## Tor config\n%include /etc/torrc.d/*.conf\n",
    "etc/torrc.d/65_gateway.conf": "ControlPort 9052\nCookieAuthentication 1\n",
    "etc/torrc.d/95_whonix.conf": "%include /usr/local/etc/torrc.d/*.conf\n",
    "usr/local/etc/torrc.d/README": "user settings go in *.conf files here\n",
    "usr/share/tor/tor-service-defaults-torrc": "DataDirectory /var/lib/tor\nSocksPort 9050\n",
    "usr/share/tor/tor-service-defaults-torrc.anondist.base": "SocksPort 10.152.152.10:9100\nDnsPort 127.0.0.1:5400\n",
    "etc/whonix_firewall.d/30_whonix_gateway_default.conf": (
        "GATEWAY_ALLOW_INCOMING_OR_PORT=0\nGATEWAY_ALLOW_INCOMING_DIR_PORT=0\n"
        "GATEWAY_ALLOW_INCOMING_SSH=0\n#EXTERNAL_OPEN_PORTS+=\" 22 \"\n#EXTERNAL_OPEN_ALL=true\n"),
    "etc/whonix_firewall.d/50_user.conf": "## your settings\n",
    "usr/lib/systemd/system/tor.service": "[Service]\nType=oneshot\nExecStart=/bin/true\n",
    "usr/lib/systemd/system/tor@default.service": (
        "[Service]\nExecStartPre=/usr/bin/tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc "
        "-f /etc/tor/torrc --RunAsDaemon 0 --verify-config\n"
        "ExecStart=/usr/bin/tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc -f /etc/tor/torrc "
        "--RunAsDaemon 0\nExecReload=/bin/kill -HUP ${MAINPID}\n"),
    # The template for extra instances; unused, since none exist.
    "usr/lib/systemd/system/tor@.service": (
        "[Service]\nExecStart=/usr/bin/tor --defaults-torrc /run/tor-instances/%i.defaults "
        "-f /etc/tor/instances/%i/torrc\n"),
    "usr/lib/systemd/system/ssh.service": "[Service]\nExecStart=/usr/sbin/sshd -D\n",
}
