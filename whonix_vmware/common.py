"""Shared pieces: the error every check raises, safe names, running tools."""

from __future__ import annotations

import re
import subprocess
from pathlib import PurePosixPath

CHUNK = 4 * 1024 * 1024


SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ConversionError(Exception):
    pass


def safe_name(name: str, what: str) -> str:
    if not SAFE_NAME.match(name) or PurePosixPath(name).name != name:
        raise ConversionError(f"unsafe {what} name in OVF: {name!r}")
    return name


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)
