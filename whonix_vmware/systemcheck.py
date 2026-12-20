"""Whonix's systemcheck warns on every start that VMware is unsupported.

Whonix supports only VirtualBox and KVM; the README says so up front. So
both VMs get a settings file that skips that one check
(check_virtualizer), exactly as systemcheck's own message suggests, and
every other check keeps running. The file sorts after systemcheck's
30_default.conf and before the user's own 50_user.conf, which it leaves
alone. Delete it in the guest to see the warning again."""

from __future__ import annotations

from pathlib import Path

from .guestfs import guest_file_kind, guest_image, guest_real_path, write_guest_file

SYSTEMCHECK_DIR = "/etc/systemcheck.d"


SYSTEMCHECK_CONF = f"{SYSTEMCHECK_DIR}/40_whonix-vmware.conf"


SYSTEMCHECK_SETTINGS = """\
## Added by whonix2vmware. Whonix does not support VMware, and the README
## of whonix2vmware says so; this only hides that one systemcheck warning.
## Delete this file to see it again.
systemcheck_skip_functions+=" check_virtualizer "
"""


def hide_vmware_warning(raw: Path, work: Path) -> bool:
    """Add the settings file; False if the guest has no systemcheck folder
    (and so nothing that shows the warning)."""
    img = guest_image(raw)
    folder = guest_real_path(img, SYSTEMCHECK_DIR)
    if folder is None or guest_file_kind(img, folder) != "dir":
        return False
    # Root-owned and not world-writable: systemcheck refuses such files.
    write_guest_file(img, f"{folder}/{SYSTEMCHECK_CONF.rsplit('/', 1)[1]}", SYSTEMCHECK_SETTINGS, 0, 0, 0o644, work)
    return True
