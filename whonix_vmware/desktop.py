"""Desktop integration (EXPERIMENTAL): clipboard and screen resizing.

These need open-vm-tools-desktop in the guest. The rest of VMware Tools
reports guest details to the host, syncs the clock, runs host commands in
the guest, or shares folders. Packages can't be installed offline without
root, so the Workstation gets a setup command to run once from Whonix's
sysmaint session: vm-scripts/whonix-vmware-desktop-setup, copied unchanged. It
fails closed; see that script and the README."""

from __future__ import annotations

import re
from pathlib import Path

from .common import ConversionError
from .guestfs import guest_file_kind, guest_image, read_guest_file, write_guest_file

GUEST_DESKTOP_SETUP_PATH = "/usr/local/sbin/whonix-vmware-desktop-setup"


# The setup command itself is a separate file that comes with this script,
# vm-scripts/whonix-vmware-desktop-setup; it is copied into the guest unchanged.
GUEST_DESKTOP_SETUP_SOURCE = Path(__file__).resolve().parent.parent / "vm-scripts" / "whonix-vmware-desktop-setup"


def desktop_setup_script() -> str:
    """The desktop setup command to put into the Workstation."""
    src = GUEST_DESKTOP_SETUP_SOURCE
    if src.is_symlink() or not src.is_file():
        raise ConversionError(f"{src} is missing; it comes with whonix2vmware.py (download the whole project)")
    text = src.read_text()
    if not text.startswith("#!/bin/bash\n") or f"SELF={GUEST_DESKTOP_SETUP_PATH}\n" not in text:
        raise ConversionError(f"{src} is not the whonix2vmware desktop setup script")
    return text


# A graphical session: Xorg, or Xwayland under a Wayland compositor (Whonix
# 18 LXQt runs on labwc). VMware's clipboard agent is an X11 program; under
# Wayland it works through Xwayland.
DESKTOP_PACKAGES = {"xserver-xorg-core", "xwayland"}


def has_desktop_packages(dpkg_status: str) -> bool:
    for stanza in dpkg_status.split("\n\n"):
        pkg = re.search(r"^Package: (\S+)$", stanza, re.M)
        state = re.search(r"^Status: (.+)$", stanza, re.M)
        if pkg and state and pkg.group(1) in DESKTOP_PACKAGES and state.group(1).endswith(" installed"):
            return True
    return False


def guest_has_desktop(img: str, work: Path) -> bool:
    if guest_file_kind(img, "/var/lib/dpkg/status", follow=True) != "file":
        raise ConversionError("the Workstation has no /var/lib/dpkg/status: not a Debian-based guest")
    return has_desktop_packages(read_guest_file(img, "/var/lib/dpkg/status", work))


def add_desktop_setup(raw: Path, work: Path) -> bool:
    img = guest_image(raw)
    if not guest_has_desktop(img, work):
        return False
    write_guest_file(img, GUEST_DESKTOP_SETUP_PATH, desktop_setup_script(), 0, 0, 0o755, work)
    return True
