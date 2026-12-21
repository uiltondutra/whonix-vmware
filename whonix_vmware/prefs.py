"""VMware Workstation's own preferences (~/.vmware/preferences).

Each converted pair's VMs are joined by a LAN segment id in their .vmx files.
VMware's settings window only shows segments listed by name in the
preferences, and otherwise says that a LAN segment must be selected, so the
tool adds the pair's segment there as "Whonix <folder name>". The VMs are
joined by the id either way; the name is only for that window."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path


def preferences_file() -> Path:
    return Path.home() / ".vmware" / "preferences"


def _escape(value: str) -> str:
    # VMware writes a few characters (such as " # and |) as |XX in hex.
    return "".join(f"|{ord(c):02X}" if c in '"#|' or ord(c) < 0x20 else c for c in value)


def unescape(value: str) -> str:
    return re.sub(r"\|([0-9A-Fa-f]{2})", lambda h: chr(int(h.group(1), 16)), value)


def name_segment(name: str, pvn_id: str, file: Path | None = None) -> None:
    """List the LAN segment pvn_id as name in VMware's preferences, moving
    the name if a segment already has it (after converting again, the pair
    has a new segment). Everything else in the file is kept as it is."""
    file = file or preferences_file()
    try:
        lines = file.read_text(errors="surrogateescape").splitlines()
        mode = file.stat().st_mode & 0o777
    except FileNotFoundError:
        lines, mode = ['.encoding = "UTF-8"'], 0o600
    entry = re.compile(r'\s*pref\.namedPVNs(\d+)\.(name|pvnID)\s*=\s*"(.*)"\s*')
    count_re = re.compile(r'\s*pref\.namedPVNs\.count\s*=\s*"(\d+)"\s*')
    count = next((int(m.group(1)) for line in lines if (m := count_re.fullmatch(line))), 0)
    index = next((int(m.group(1)) for line in lines if (m := entry.fullmatch(line))
                  and m.group(2) == "name" and unescape(m.group(3)) == name), None)
    if index is None:
        index = count
        new_count = f'pref.namedPVNs.count = "{count + 1}"'
        if any(count_re.fullmatch(line) for line in lines):
            lines = [new_count if count_re.fullmatch(line) else line for line in lines]
        else:
            lines.append(new_count)
        lines += [f'pref.namedPVNs{index}.name = "{_escape(name)}"',
                  f'pref.namedPVNs{index}.pvnID = "{pvn_id}"']
    else:
        lines = [f'pref.namedPVNs{index}.pvnID = "{pvn_id}"'
                 if (m := entry.fullmatch(line)) and int(m.group(1)) == index and m.group(2) == "pvnID"
                 else line for line in lines]
    file.parent.mkdir(mode=0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".preferences.", dir=file.parent)
    try:
        with os.fdopen(fd, "w", errors="surrogateescape") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, mode)
        os.replace(tmp, file)
    except BaseException:
        os.unlink(tmp)
        raise


def vmware_is_open(proc: Path = Path("/proc")) -> bool:
    """Whether VMware Workstation's window is running. It keeps its
    preferences in memory, so it shows a newly named segment only after it
    is opened again."""
    for comm in proc.glob("[0-9]*/comm"):
        try:
            if comm.read_text().strip() == "vmware":
                return True
        except OSError:
            continue
    return False
