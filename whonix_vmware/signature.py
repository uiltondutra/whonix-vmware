"""The OVA's OpenPGP signature (<image>.ova.asc).

It is checked in a throwaway keyring that holds only the key file the user
gave, and accepted only if the signing key's primary fingerprint is
Whonix's, as published on
https://www.whonix.org/wiki/Main/Project_Signing_Key . The signature's
file@name notation must name this image, so a genuine signature for a
different (for example older) image is refused too."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .common import CHUNK, ConversionError, run

WHONIX_SIGNING_KEY_FPR = "916B8D99C38EAF5E8ADC7A2A8D66066A2EEACCDA"


def _unescape_notation(value: str) -> str:
    return re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), value)


def _notations(status: list[list[str]], wanted: str) -> list[str]:
    """Values of one notation from gpg --status-fd lines. A value follows its
    NOTATION_NAME as one or more NOTATION_DATA lines (NOTATION_FLAGS may sit
    in between)."""
    values, current = [], None
    for fields in status:
        if fields[0] == "NOTATION_NAME":
            if current is not None:
                values.append(current)
            current = "" if fields[1:] == [wanted] else None
        elif fields[0] == "NOTATION_DATA" and current is not None and len(fields) > 1:
            current += _unescape_notation(fields[1])
        elif fields[0] not in ("NOTATION_FLAGS", "NOTATION_DATA") and current is not None:
            values.append(current)
            current = None
    if current is not None:
        values.append(current)
    return values


def verify_signature(image: Path, signature: Path, key_file: Path, snapshot: Path | None = None) -> str:
    """Verify image against signature with only key_file trusted. Returns
    the signer's primary key fingerprint.

    With snapshot, the image is read once and each chunk goes both to gpg
    and to that file, so the snapshot holds exactly the bytes that were
    verified, whatever happens to the original file afterwards. Convert the
    snapshot, never the original."""
    if not shutil.which("gpg"):
        raise ConversionError("gpg is needed to verify the Whonix signature (or pass --skip-signature-check)")
    for f, what in ((signature, "signature"), (key_file, "Whonix signing key")):
        if not f.is_file():
            raise ConversionError(f"{what} {f} not found; download it from the Whonix website "
                                  "(see the README, step 2) or pass --skip-signature-check")
    home = Path(tempfile.mkdtemp(prefix="whonix-vmware-gpg-"))
    try:
        home.chmod(0o700)
        base = ["gpg", "--batch", "--no-tty", "--no-autostart", "--homedir", str(home)]
        res = run([*base, "--import", str(key_file)])
        if res.returncode != 0:
            raise ConversionError(f"cannot import {key_file}: {res.stderr.strip()}")
        sig_bytes = signature.read_bytes()
        (home / "image.asc").write_bytes(sig_bytes)
        with open(home / "status", "w+b") as out, open(home / "stderr", "w+b") as err:
            proc = subprocess.Popen([*base, "--status-fd", "1", "--verify", str(home / "image.asc"), "-"],
                                    stdin=subprocess.PIPE, stdout=out, stderr=err)
            assert proc.stdin is not None
            try:
                with open(image, "rb") as src, open(snapshot or os.devnull, "wb") as copy:
                    while chunk := src.read(CHUNK):
                        proc.stdin.write(chunk)
                        if snapshot:
                            copy.write(chunk)
            except BrokenPipeError:
                pass
            finally:
                proc.stdin.close()
                returncode = proc.wait()
            out.seek(0)
            err.seek(0)
            res = subprocess.CompletedProcess(proc.args, returncode, out.read().decode(errors="replace"),
                                              err.read().decode(errors="replace"))
        status = [line.split()[1:] for line in res.stdout.splitlines() if line.startswith("[GNUPG:] ")]
        codes = {fields[0] for fields in status if fields}
        if bad := codes & {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY"}:
            raise ConversionError(f"signature check of {image.name} FAILED ({', '.join(sorted(bad))}). "
                                  "Do not use this file.")
        valid = [fields for fields in status if fields[0] == "VALIDSIG"]
        if res.returncode != 0 or "GOODSIG" not in codes or len(valid) != 1:
            raise ConversionError(f"signature check of {image.name} failed: {res.stderr.strip()}")
        primary = valid[0][-1].upper()
        if primary != WHONIX_SIGNING_KEY_FPR:
            raise ConversionError(f"{image.name} is signed by key {primary}, not by Whonix's signing key "
                                  f"{WHONIX_SIGNING_KEY_FPR}. Do not use this file.")
        names = _notations(status, "file@name")
        if not names:
            raise ConversionError(f"the signature does not say which file it is for (no file@name "
                                  f"notation), so it cannot prove it is for {image.name}. Do not use this file.")
        if image.name not in names:
            raise ConversionError(f"the signature is for {names[0]}, not for {image.name}. "
                                  "Do not use this file.")
        return primary
    finally:
        run(["gpgconf", "--homedir", str(home), "--kill", "all"])
        shutil.rmtree(home, ignore_errors=True)
