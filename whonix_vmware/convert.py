"""One conversion: read and verify the OVA, check the guests, convert the
disks and write the VMs.

The OVA is read once into a private snapshot while its signature is
checked; everything after works on that snapshot. A new bundle is built in
a staging folder and replaces an older one (--force) only once it is
complete; an interrupted replacement is undone on the next run. One run at
a time may use an output folder (it is locked)."""

from __future__ import annotations

import argparse
import fcntl
import glob
import io
import json
import os
import secrets
import shutil
import tarfile
import tempfile
from pathlib import Path
from typing import IO

from . import prefs
from .common import ConversionError, run
from .desktop import GUEST_DESKTOP_SETUP_PATH, add_desktop_setup
from .gateway import gateway_client_problems
from .guestfs import convert_disk, guest_image
from .guestnet import GatewayNet, NatPlan, patch_guest_network
from .isolation import GUEST_PROBES_PATH, add_isolation_probes
from .ovf import VM, Layout, Manifest, copy_verified, parse_manifest, parse_ovf, validate_layout
from .signature import WHONIX_SIGNING_KEY_FPR, verify_signature
from .systemcheck import SYSTEMCHECK_CONF, hide_vmware_warning
from .vmx import is_workstation, random_pvn_id, render_vmx
from .workstation import workstation_network_problems

GUEST_CHECKS = {
    "gateway": (gateway_client_problems,
                "the Gateway is not set up as a Tor client only (it could relay traffic for others, act as "
                "an exit or bridge, or accept incoming connections)",
                "no relay, exit or bridge settings found; no incoming connections allowed"),
    "workstation": (workstation_network_problems,
                    "the Workstation's network is not limited to the Gateway (with a wrongly attached "
                    "adapter it could reach the internet directly)",
                    "fixed internal addresses, the Gateway as only next hop, no DHCP"),
}


def check_guest(role: str, raw: Path, work: Path) -> None:
    """Refuse the disk if the role's check finds problems."""
    find, refusal, passed = GUEST_CHECKS[role]
    if problems := find(guest_image(raw), work):
        raise ConversionError(f"{refusal}: " + "; ".join(problems))
    print(f"    checked: {passed}")


def _find_member(tar: tarfile.TarFile, suffix: str) -> tarfile.TarInfo | None:
    found = [m for m in tar.getmembers() if m.isfile() and m.name.lower().endswith(suffix)]
    if len(found) > 1:
        raise ConversionError(f"OVA holds more than one {suffix} file")
    return found[0] if found else None


def _open_member(tar: tarfile.TarFile, member: tarfile.TarInfo) -> IO[bytes]:
    f = tar.extractfile(member)
    if f is None:
        raise ConversionError(f"{member.name} is not a regular file in the OVA")
    return f


def _in_use(bundle: Path) -> list[Path]:
    """VMware keeps *.lck folders next to files of a VM that is open."""
    return sorted(bundle.rglob("*.lck")) if bundle.exists() else []


RECORD = "whonix-vmware.json"


LOCK_FILE = ".whonix-vmware.lock"


SNAPSHOT_PREFIX = ".whonix-vmware-snapshot-"


def lock_output(out_root: Path):
    """Hold an exclusive lock on out_root for the whole run, so that recovery,
    address selection and publishing never race another converter. The
    kernel releases it if the process dies."""
    out_root.mkdir(parents=True, exist_ok=True)
    handle = open(out_root / LOCK_FILE, "a")  # noqa: SIM115 - held until main() closes it
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        raise ConversionError(f"another convert-whonix.py is converting into {out_root}; "
                              "wait for it to finish") from None
    return handle


def _gateway_addresses(out_root: Path, skip: Path) -> set[str]:
    """Gateway addresses of the other bundles converted into out_root."""
    found = set()
    for rec in sorted(out_root.glob(f"*/{RECORD}")) if out_root.is_dir() else []:
        if rec.parent == skip:
            continue
        try:
            addr = json.loads(rec.read_text()).get("gateway_address")
        except (OSError, ValueError, AttributeError):
            continue
        if addr:
            found.add(addr)
    return found


def _previous_address(bundle: Path) -> str | None:
    try:
        return json.loads((bundle / RECORD).read_text()).get("gateway_address")
    except (OSError, ValueError, AttributeError):
        return None


def _recover(out_root: Path, bundle: Path) -> None:
    """Clean up after a run that was interrupted.

    A replacement first renames the old bundle to .<name>.old-<random>, then
    renames the finished staging folder .<name>.new-<random> to <name>, then
    deletes the backup. If the process stopped in between, the backup may be
    the only copy left: put it back. Staging folders are never complete (a
    finished one is renamed away at once), so they are removed. Only called
    while holding the output lock, so nothing found here is in use."""
    if not out_root.is_dir():
        return
    for stale in out_root.glob(f"{SNAPSHOT_PREFIX}*"):
        shutil.rmtree(stale, ignore_errors=True)
    olds = sorted(out_root.glob(f".{glob.escape(bundle.name)}.old-*"))
    for stale in out_root.glob(f".{glob.escape(bundle.name)}.new-*"):
        print(f"    removing unfinished {stale.name} from an interrupted run")
        shutil.rmtree(stale)
    if not bundle.exists() and olds:
        if len(olds) > 1:
            raise ConversionError(f"{bundle} is missing and there are several backups of it in {out_root} "
                                  f"({', '.join(o.name for o in olds)}); rename the one to keep to {bundle.name}")
        print(f"    restoring {bundle.name} from {olds[0].name}, left by an interrupted run")
        olds[0].rename(bundle)
        olds = []
    for stale in olds:
        print(f"    removing old backup {stale.name}")
        shutil.rmtree(stale)


def _convert_vm(vm: VM, tar: tarfile.TarFile, manifest: Manifest, vm_dir: Path, args: argparse.Namespace,
                plan: NatPlan | None, lan_pvn: str) -> None:
    work = vm_dir.parent / f".{vm.name}.work"
    work.mkdir(parents=True)
    vm_dir.mkdir()
    desktop = False
    try:
        disk_files = []
        nat_nics = [n for n, (kind, _) in enumerate(vm.nics) if kind == "nat"]
        for i, disk in enumerate(vm.disks):
            member = tar.getmember(disk)
            if not member.isfile():
                raise ConversionError(f"{disk} is not a regular file in the OVA")
            raw = work / f"source-{i}.vmdk"
            print(f"  {vm.name}: extracting {disk} ({member.size / 2**20:.0f} MiB)", flush=True)
            with _open_member(tar, member) as src, open(raw, "wb") as dst:
                copy_verified(disk, src, manifest, dst)
            name = f"{vm.name}.vmdk" if i == 0 else f"{vm.name}-{i}.vmdk"
            if i == 0:
                # The system disk is always checked, and maybe edited, on a
                # sparse raw copy; the vmdk is then built from that copy.
                flat = work / "guest.raw"
                res = run(["qemu-img", "convert", "-f", "vmdk", "-O", "raw", str(raw), str(flat)])
                if res.returncode != 0:
                    raise ConversionError(f"qemu-img failed: {res.stderr.strip()}")
                raw.unlink()
                check_guest("workstation" if is_workstation(vm) else "gateway", flat, work)
                if plan and nat_nics:
                    patch_guest_network(flat, nat_nics, plan, work)
                    print(f"    set eth{nat_nics[0]} to {plan[0]}/{plan[1]} via {plan[2]}")
                if hide_vmware_warning(flat, work):
                    print(f"    added {SYSTEMCHECK_CONF}: systemcheck no longer warns that VMware is unsupported")
                if is_workstation(vm) and add_isolation_probes(flat, work):
                    print(f"    added {GUEST_PROBES_PATH} for ./check-isolation.py")
                if args.desktop_integration and is_workstation(vm):
                    desktop = add_desktop_setup(flat, work)
                    print(f"    added {GUEST_DESKTOP_SETUP_PATH} for screen resizing (experimental)" if desktop
                          else "    note: no desktop in this guest; desktop integration skipped")
                convert_disk(flat, vm_dir / name, src_format="raw")
                flat.unlink()
            else:
                convert_disk(raw, vm_dir / name)
                raw.unlink()
            disk_files.append(name)
        vmx = vm_dir / f"{vm.name}.vmx"
        vmx.write_text(render_vmx(vm, disk_files, args.hw_version, lan_pvn, desktop))
        os.chmod(vmx, 0o644)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def convert_ova(ova: Path, out_root: Path, args: argparse.Namespace,
                gateway_net: GatewayNet | None = None) -> Layout:
    """Convert one OVA. The new bundle is built next to the output and only
    replaces an existing one (with --force) once it is complete."""
    print(f"==> {ova.name}", flush=True)
    bundle = out_root / ova.name.removesuffix(".ova").removesuffix(".Intel_AMD64")
    _recover(out_root, bundle)
    if bundle.exists() and not args.force:
        raise ConversionError(f"{bundle} already exists (use --force to replace it)")
    if locks := _in_use(bundle):
        raise ConversionError(f"{bundle} is open in VMware ({locks[0].name}); close it first")
    snap_dir = Path(tempfile.mkdtemp(prefix=SNAPSHOT_PREFIX, dir=out_root))  # mode 0700
    try:
        source = ova
        if not args.skip_signature_check:
            key = args.signing_key or ova.parent / "derivative.asc"
            source = snap_dir / ova.name
            print("    checking the signature while copying the image to a private snapshot", flush=True)
            verify_signature(ova, Path(f"{ova}.asc"), key, snapshot=source)
            print(f"    signature OK: signed by Whonix's key {WHONIX_SIGNING_KEY_FPR}")
        else:
            print("    WARNING: signature not checked (--skip-signature-check); nothing proves this image "
                  "comes from Whonix")
        return _convert_source(ova, source, bundle, out_root, args, gateway_net)
    finally:
        shutil.rmtree(snap_dir, ignore_errors=True)


def _convert_source(ova: Path, source: Path, bundle: Path, out_root: Path, args: argparse.Namespace,
                    gateway_net: GatewayNet | None) -> Layout:
    with tarfile.open(source, "r:") as tar:
        ovf_member = _find_member(tar, ".ovf")
        if ovf_member is None:
            raise ConversionError(f"{ova}: no .ovf file inside")
        mf_member = _find_member(tar, ".mf")
        if mf_member is None:
            raise ConversionError(f"{ova}: no manifest (.mf) inside, so its files cannot be verified")
        manifest = parse_manifest(_open_member(tar, mf_member).read().decode())

        ovf_bytes = _open_member(tar, ovf_member).read()
        copy_verified(ovf_member.name, io.BytesIO(ovf_bytes), manifest)
        vms = parse_ovf(ovf_bytes.decode("utf-8"))
        layout = validate_layout(vms)
        layout.workstation.memory_mb = args.workstation_memory
        for vm in vms:
            for disk in vm.disks:
                if disk not in manifest:
                    raise ConversionError(f"{disk} is not listed in the OVA manifest, so it cannot be verified")

        plan = None
        if gateway_net is not None:
            plan = gateway_net.choose(_gateway_addresses(out_root, bundle), _previous_address(bundle))
        segment = f"Whonix {bundle.name}"
        lan_pvn = random_pvn_id()  # a private internal network for this pair
        out_root.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=f".{bundle.name}.new-", dir=out_root))
        os.chmod(stage, 0o755)
        try:
            for vm in (layout.gateway, layout.workstation):
                _convert_vm(vm, tar, manifest, stage / vm.name, args, plan, lan_pvn)
                nets = ", ".join(k if k != "lan" else f"LAN segment '{segment}'" for k, _ in vm.nics)
                print(f"  {vm.name}: {vm.cpus} vCPU, {vm.memory_mb} MiB, {vm.firmware}, NICs: {nets}")
            record = {"image": ova.name, "lan_segment": segment,
                      "gateway_address": plan[0] if plan else None}
            (stage / RECORD).write_text(json.dumps(record, indent=2) + "\n")
            # Swap in the finished bundle; keep the old one until that worked.
            # VMware may have opened the old VMs while we were converting.
            if locks := _in_use(bundle):
                raise ConversionError(f"{bundle} was opened in VMware ({locks[0].name}) during the conversion; "
                                      "close it and convert again")
            old = out_root / f".{bundle.name}.old-{secrets.token_hex(4)}"
            if bundle.exists():
                bundle.rename(old)
            try:
                stage.rename(bundle)
            except OSError:
                if old.exists():
                    old.rename(bundle)
                raise
            shutil.rmtree(old, ignore_errors=True)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
    _name_segment(segment, lan_pvn)
    for vm in (layout.gateway, layout.workstation):
        print(f"    -> {bundle / vm.name / (vm.name + '.vmx')}")
    return layout


def _name_segment(segment: str, lan_pvn: str) -> None:
    """Show the pair's LAN segment by name in VMware's settings window. The
    VMs are joined by its id either way, so a failure here is only a note."""
    try:
        prefs.name_segment(segment, lan_pvn)
    except OSError as e:
        print(f"    note: could not name the LAN segment in VMware's preferences ({e}). The VMs work, but "
              "VMware's settings window says a LAN segment must be selected: click Cancel there, and "
              "never switch the network adapter to NAT or Bridged")
        return
    print(f"    named the LAN segment '{segment}' in VMware's preferences")
    if prefs.vmware_is_open():
        print("    note: close VMware Workstation and open it again to see the segment's name")
