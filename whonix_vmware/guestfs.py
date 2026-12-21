"""Reading and writing a guest's ext4 root filesystem offline with debugfs
(no root, no mounting).

Symlinks are always resolved inside the guest's filesystem, one path
component at a time as Linux does, never on the host."""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .common import ConversionError, run

LINUX_PARTITION_TYPES = {"4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709",  # Linux root (x86-64)
                         "0FC63DAF-8483-4772-8E79-3D69D8477DE4"}  # Linux filesystem


def root_partition_offset(raw: Path) -> int:
    res = run(["sfdisk", "--json", str(raw)])
    if res.returncode != 0:
        raise ConversionError(f"cannot read partition table: {res.stderr.strip()}")
    table = json.loads(res.stdout)["partitiontable"]
    parts = [p for p in table["partitions"] if p.get("type", "").upper() in LINUX_PARTITION_TYPES]
    if not parts:
        raise ConversionError("no Linux root partition found on the disk")
    part = max(parts, key=lambda p: p["size"])
    return part["start"] * table.get("sectorsize", 512)


def guest_image(raw: Path) -> str:
    return f"{raw}?offset={root_partition_offset(raw)}"


def debugfs_quote(path: Path | str) -> str:
    """Quote a path for a debugfs command (debugfs splits on spaces)."""
    text = str(path)
    if '"' in text or "\n" in text:
        raise ConversionError(f"unsupported character in path: {text!r}")
    return f'"{text}"'


def _stat(img: str, guest_path: str) -> str | None:
    """debugfs's description of a guest path (not following a symlink), or
    None if it does not exist."""
    res = run(["debugfs", "-R", f"stat {debugfs_quote(guest_path)}", img])
    if "File not found by ext2_lookup" in res.stdout + res.stderr:
        return None
    if res.returncode != 0 or "Type: " not in res.stdout:
        raise ConversionError(f"cannot read the guest filesystem: {res.stderr.strip()}")
    return res.stdout


def _kind(stat: str) -> str:
    m = re.search(r"Type: (\w+)", stat)
    return {"regular": "file", "symlink": "link", "directory": "dir"}.get(m.group(1) if m else "", "other")


def guest_file_kind(img: str, guest_path: str, follow: bool = False) -> str | None:
    """file | link | dir | other, or None if the path does not exist. With
    follow, symlinks are followed inside the guest, and one that leads
    nowhere is "broken link"."""
    if not follow:
        stat = _stat(img, guest_path)
        return None if stat is None else _kind(stat)
    real = guest_real_path(img, guest_path)
    if real is None:
        return "broken link" if guest_file_kind(img, guest_path) == "link" else None
    return guest_file_kind(img, real)


def guest_link_target(img: str, path: str, stat: str | None = None) -> str:
    """Where a guest symlink points, as written in the link."""
    stat = stat if stat is not None else _stat(img, path) or ""
    if m := re.search(r'Fast link dest: "(.*)"', stat):
        return m.group(1)
    tmp = Path(tempfile.mkdtemp())  # a long target is kept in a data block
    try:
        run(["debugfs", "-R", f"dump {debugfs_quote(path)} {debugfs_quote(tmp / 'link')}", img])
        target = (tmp / "link").read_text() if (tmp / "link").is_file() else ""
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not target:
        raise ConversionError(f"cannot read the symlink {path} in the guest")
    return target


def _components(path: str) -> list[str]:
    """A path's parts. A trailing slash becomes a final ".", so the part
    before it must be a folder, as Linux requires."""
    parts = [p for p in path.split("/") if p]
    return parts + ["."] if parts and path.endswith("/") else parts


def guest_real_path(img: str, guest_path: str) -> str | None:
    """The path a guest path finally points to, or None if it leads nowhere.
    Like Linux, each component is looked up in order inside the guest's
    filesystem (never the host's): a symlink is replaced by its target
    before any ".." after it is applied, and a path or link target ending
    in "/" must lead to a folder."""
    rest = _components(guest_path)
    path, hops = "/", 0  # path never contains a symlink
    while rest:
        part = rest.pop(0)
        if part == ".":
            continue
        if part == "..":
            path = posixpath.dirname(path)
            continue
        nxt = posixpath.join(path, part)
        stat = _stat(img, nxt)
        if stat is None:
            return None
        kind = _kind(stat)
        if kind == "link":
            hops += 1
            if hops > 40:
                raise ConversionError(f"too many symlinks at {guest_path} in the guest")
            target = guest_link_target(img, nxt, stat)
            if target.startswith("/"):
                path = "/"
            rest = _components(target) + rest
            continue
        if rest and kind != "dir":
            return None  # a file can't have anything below it
        path = nxt
    return path


def read_guest_file(img: str, guest_path: str, work: Path) -> str:
    """A guest file's text; a symlink is followed inside the guest."""
    real = guest_real_path(img, guest_path)
    if real is None:
        raise ConversionError(f"cannot read {guest_path} from the guest: it does not exist")
    out = work / "guest-file.read"
    out.unlink(missing_ok=True)
    res = run(["debugfs", "-R", f"dump {debugfs_quote(real)} {debugfs_quote(out)}", img])
    if not out.is_file():
        raise ConversionError(f"cannot read {guest_path} from the guest: {res.stderr.strip()}")
    text = out.read_text()
    out.unlink()
    return text


def write_guest_file(img: str, guest_path: str, text: str, uid: int, gid: int, mode: int, work: Path) -> None:
    """Create or replace one file in an ext4 image, then check the result."""
    local = work / "guest-file.new"
    local.write_text(text)
    folder, name = guest_path.rsplit("/", 1)
    script = work / "debugfs.cmd"
    q = debugfs_quote(name)
    rm = f"rm {q}\n" if guest_file_kind(img, guest_path) is not None else ""
    script.write_text(f"cd {debugfs_quote(folder)}\n{rm}write {debugfs_quote(local)} {q}\n"
                      f"sif {q} uid {uid}\nsif {q} gid {gid}\nsif {q} mode 0100{mode:03o}\n")
    res = run(["debugfs", "-w", "-f", str(script), img])
    if read_guest_file(img, guest_path, work) != text:
        raise ConversionError(f"writing {guest_path} into the guest failed: {res.stderr.strip()}")
    fsck = run(["e2fsck", "-fn", img])
    if fsck.returncode != 0:
        raise ConversionError(f"guest filesystem check failed after writing {guest_path}:\n"
                              f"{fsck.stdout}{fsck.stderr}")
    local.unlink()


def write_guest_symlink(img: str, guest_path: str, target: str) -> None:
    """Create a symlink in an ext4 image (replacing nothing), then check the
    result."""
    if guest_file_kind(img, guest_path) is not None:
        raise ConversionError(f"{guest_path} already exists in the guest")
    res = run(["debugfs", "-w", "-R", f"symlink {debugfs_quote(guest_path)} {debugfs_quote(target)}", img])
    if guest_file_kind(img, guest_path) != "link" or guest_link_target(img, guest_path) != target:
        raise ConversionError(f"creating the link {guest_path} in the guest failed: {res.stderr.strip()}")
    fsck = run(["e2fsck", "-fn", img])
    if fsck.returncode != 0:
        raise ConversionError(f"guest filesystem check failed after linking {guest_path}:\n{fsck.stdout}{fsck.stderr}")


def list_guest_dir(img: str, guest_path: str) -> dict[str, str] | None:
    """{name: kind} of a guest folder (kind: file | link | dir | other), or
    None if the folder does not exist."""
    res = run(["debugfs", "-R", f"ls -p {debugfs_quote(guest_path)}", img])
    if "File not found by ext2_lookup" in res.stdout + res.stderr:
        return None
    if res.returncode != 0:
        raise ConversionError(f"cannot list {guest_path} in the guest: {res.stderr.strip()}")
    entries = {}
    for line in res.stdout.splitlines():
        fields = line.split("/")
        if len(fields) < 7 or fields[5] in (".", ".."):
            continue
        mode = fields[2]
        kind = ("file" if mode.startswith("10") else "link" if mode.startswith("12")
                else "dir" if mode.startswith("4") or mode.startswith("04") else "other")
        entries[fields[5]] = kind
    return entries


def guest_glob(img: str, pattern: str) -> list[str]:
    """Guest paths matching an absolute shell pattern, with wildcards in
    any part (hidden names only when the part itself starts with a dot).
    Folders on the way are resolved inside the guest as Linux does (a
    symlink before any ".." after it); the matches themselves are not
    followed, so a broken link is still found."""
    parts = [p for p in pattern.split("/") if p not in ("", ".")]
    paths = ["/"]
    for i, part in enumerate(parts):
        if part == "..":
            nxt = [posixpath.dirname(p) for p in paths]
        elif not any(c in part for c in "*?["):
            nxt = [posixpath.join(p, part) for p in paths if guest_file_kind(img, posixpath.join(p, part))]
        else:
            nxt = [posixpath.join(p, name) for p in paths for name in sorted(list_guest_dir(img, p) or {})
                   if fnmatch.fnmatchcase(name, part) and (part.startswith(".") or not name.startswith("."))]
        if i < len(parts) - 1:  # a folder: continue from where it really is
            nxt = [r for r in (guest_real_path(img, p) for p in nxt) if r and guest_file_kind(img, r) == "dir"]
        paths = list(dict.fromkeys(nxt))
    return paths


def guest_files(img: str, folder: str, pattern: str, problems: list[str]) -> list[str]:
    """Regular files in a guest folder matching pattern. A symlink or other
    non-regular entry cannot be checked offline, so it counts as a problem."""
    entries = list_guest_dir(img, folder) or {}
    found = []
    for name, kind in sorted(entries.items()):
        if not fnmatch.fnmatch(name, pattern) or name.startswith("."):
            continue
        path = f"{folder}/{name}"
        if kind == "link":
            kind = guest_file_kind(img, path, follow=True)
        if kind == "file":
            found.append(path)
        elif kind != "dir":
            problems.append(f"{path} is a {kind}, which cannot be checked")
    return found


def convert_disk(src: Path, dst: Path, src_format: str = "vmdk") -> None:
    """A growable (monolithicSparse) VMware disk, which Workstation opens directly."""
    cmd = ["qemu-img", "convert", "-p", "-f", src_format, "-O", "vmdk",
           "-o", "subformat=monolithicSparse,adapter_type=ide", str(src), str(dst)]
    print("    converting the disk", flush=True)
    if subprocess.run(cmd).returncode != 0:
        raise ConversionError(f"disk conversion failed: {' '.join(cmd)}")
