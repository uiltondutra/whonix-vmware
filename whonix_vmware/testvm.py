"""The throwaway test VM for step 2 of the isolation check.

The capture is only worth something if it would see a leak, so step 2 shows it
the probes from a normal VM on NAT and on bridged. That VM is built from
Debian's official "nocloud" cloud image, with a startup service that sends
the same three probes every few seconds: no installing, no typing. It is
built for each check, in VMware's folder for VMs, and deleted once step 2
is over.

Debian publishes only SHA512 checksums for its cloud images (no signature),
so the image is checked against SHA512SUMS from cloud.debian.org over HTTPS.
The test VM never touches Whonix: it only sends probes."""

from __future__ import annotations

import hashlib
import shutil
import tempfile
import urllib.request
from pathlib import Path

from .common import ConversionError, run
from .guestfs import convert_disk, guest_image, write_guest_file, write_guest_symlink

DEBIAN_IMAGES = "https://cloud.debian.org/images/cloud/trixie/latest/"
DEBIAN_IMAGE = "debian-13-nocloud-amd64.qcow2"

TEST_VM_NAME = "whonix-vmware-test-VM"

GUEST_PROBE_SCRIPT = "/usr/local/sbin/whonix-vmware-test-probes"
GUEST_PROBE_UNIT = "/etc/systemd/system/whonix-vmware-test-probes.service"
GUEST_PROBE_WANTS = "/etc/systemd/system/multi-user.target.wants/whonix-vmware-test-probes.service"


def _probe_lines() -> list[str]:
    from .isolation import TEST_VM_PROBES  # the same probes as the ones to paste

    return [line.removesuffix("; echo done") for line in TEST_VM_PROBES]


PROBE_SCRIPT = (
    "#!/bin/bash\n"
    "# Added by whonix-vmware's isolation check. This throwaway VM sends the\n"
    "# check's three probes every few seconds, so the capture can be shown to see them.\n"
    "while true; do\n" + "".join(f"  {line}\n" for line in _probe_lines()) + "  sleep 5\ndone\n"
)

PROBE_UNIT = f"""\
[Unit]
Description=whonix-vmware isolation check probes (throwaway test VM)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart={GUEST_PROBE_SCRIPT}

[Install]
WantedBy=multi-user.target
"""


def expected_sha512(sums: str, name: str) -> str:
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == name:
            return parts[0].lower()
    raise ConversionError(f"{name} is not listed in Debian's SHA512SUMS")


def download(url: str, dest: Path, sha512: str) -> None:
    """Download to dest, keeping it only if its SHA512 matches."""
    part = dest.with_name(f".{dest.name}.part")
    digest = hashlib.sha512()
    try:
        with urllib.request.urlopen(url, timeout=60) as src, open(part, "wb") as out:
            while chunk := src.read(1 << 20):
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != sha512.lower():
            raise ConversionError(f"{url} does not match Debian's checksum. Do not use it.")
        part.rename(dest)
    finally:
        part.unlink(missing_ok=True)


def fetch_image(dest: Path) -> None:
    print(f"  Downloading Debian's {DEBIAN_IMAGE} (about 400 MB) for the test VM...", flush=True)
    with urllib.request.urlopen(DEBIAN_IMAGES + "SHA512SUMS", timeout=60) as src:
        sums = src.read().decode()
    download(DEBIAN_IMAGES + DEBIAN_IMAGE, dest, expected_sha512(sums, DEBIAN_IMAGE))
    print("  checksum OK")


def render_test_vmx(disk: str) -> str:
    settings = {
        ".encoding": "UTF-8",
        "config.version": "8",
        "virtualHW.version": "21",
        "displayName": TEST_VM_NAME,
        "annotation": "Throwaway test VM for whonix-vmware's isolation check: it sends test probes. "
                      "The check deletes it after use.",
        "guestOS": "debian12-64",
        "firmware": "bios",
        "numvcpus": "1",
        "memsize": "512",
        "sata0.present": "TRUE",
        "sata0:0.present": "TRUE",
        "sata0:0.fileName": disk,
        "ethernet0.present": "TRUE",
        "ethernet0.virtualDev": "e1000",
        "ethernet0.connectionType": "nat",
        "ethernet0.addressType": "generated",
        "floppy0.present": "FALSE",
        "usb.present": "FALSE",
        "sound.present": "FALSE",
        "tools.syncTime": "FALSE",
        "tools.remindInstall": "FALSE",
        "isolation.tools.copy.disable": "TRUE",
        "isolation.tools.paste.disable": "TRUE",
        "isolation.tools.dnd.disable": "TRUE",
        "isolation.tools.hgfs.disable": "TRUE",
        "sharedFolder.maxNum": "0",
    }
    return "".join(f'{key} = "{value}"\n' for key, value in settings.items())


def build_test_vm(root: Path) -> Path:
    """The test VM's .vmx in root, built first if it isn't there yet."""
    folder = root / TEST_VM_NAME
    vmx = folder / f"{TEST_VM_NAME}.vmx"
    if vmx.is_file():
        return vmx
    print(f"  Building the test VM in {folder}")
    root.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{TEST_VM_NAME}.new-", dir=root))
    try:
        work = stage / "work"
        work.mkdir()
        image = work / DEBIAN_IMAGE
        fetch_image(image)
        raw = work / "disk.raw"
        res = run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(image), str(raw)])
        if res.returncode != 0:
            raise ConversionError(f"qemu-img failed: {res.stderr.strip()}")
        image.unlink()
        img = guest_image(raw)
        write_guest_file(img, GUEST_PROBE_SCRIPT, PROBE_SCRIPT, 0, 0, 0o755, work)
        write_guest_file(img, GUEST_PROBE_UNIT, PROBE_UNIT, 0, 0, 0o644, work)
        write_guest_symlink(img, GUEST_PROBE_WANTS, GUEST_PROBE_UNIT)
        convert_disk(raw, stage / f"{TEST_VM_NAME}.vmdk", src_format="raw")
        shutil.rmtree(work)
        (stage / f"{TEST_VM_NAME}.vmx").write_text(render_test_vmx(f"{TEST_VM_NAME}.vmdk"))
        stage.rename(folder)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return vmx


def remove_test_vm(vmx: Path) -> None:
    """Delete the test VM built by build_test_vm, and nothing else."""
    if vmx.parent.name != TEST_VM_NAME or vmx.name != f"{TEST_VM_NAME}.vmx":
        raise ValueError(f"{vmx} is not the isolation check's test VM")
    shutil.rmtree(vmx.parent)
