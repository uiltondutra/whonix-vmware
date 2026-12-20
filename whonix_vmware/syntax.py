"""Readers for the configuration formats the guest checks parse: Tor's
torrc, systemd units, and whole-line-comment formats (ifupdown, sysctl.d)."""

from __future__ import annotations


def _logical_lines(text: str, skip_comments: bool = False) -> list[str]:
    """Tor configuration lines without comments, with lines ending in a
    backslash joined to the next. With skip_comments, a comment line inside
    a continued line is skipped instead of ending it."""
    lines, pending = [], ""
    for raw in text.splitlines():
        if skip_comments and pending and raw.lstrip().startswith("#"):
            continue
        line = raw.split("#", 1)[0].strip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        if line := (pending + line).strip():
            lines.append(line)
        pending = ""
    if pending.strip():
        lines.append(pending.strip())
    return lines


def tor_lines(text: str) -> list[str]:
    """Tor configuration lines, read both ways a comment line inside a
    continued line could be taken (ending the setting, or skipped), so
    neither reading can hide a setting."""
    return list(dict.fromkeys(_logical_lines(text) + _logical_lines(text, skip_comments=True)))


def systemd_lines(text: str) -> list[str]:
    """Lines of a systemd unit file: comment lines ("#" or ";" first) are
    skipped, even inside a continued line, and a line ending in a
    backslash continues on the next one."""
    lines, pending = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith(("#", ";")):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        if line := (pending + line).strip():
            lines.append(line)
        pending = ""
    if pending.strip():
        lines.append(pending.strip())
    return lines


def whole_line_config(text: str, markers: tuple[str, ...] = ("#",), join: bool = True) -> list[str]:
    """Lines of a format whose comments are whole lines only (ifupdown,
    sysctl.d): a "#" later in a line is part of the value. With join, a
    line ending in a backslash continues on the next one."""
    lines, pending = [], ""
    for raw in text.splitlines():
        if join and raw.rstrip().endswith("\\"):
            pending += raw.rstrip()[:-1] + " "
            continue
        line, pending = (pending + raw).strip(), ""
        if line and not line.startswith(markers):
            lines.append(line)
    if pending.strip() and not pending.strip().startswith(markers):
        lines.append(pending.strip())
    return lines


_SYSTEMD_ESCAPES = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
                    "\\": "\\", '"': '"', "'": "'", "s": " ", ";": ";"}


def systemd_words(value: str) -> list[str] | None:
    """Split a systemd command line as systemd does: quotes wrap whole words,
    C-style escapes are decoded. None if the syntax is not understood."""
    words, i, n = [], 0, len(value)
    while i < n:
        if value[i].isspace():
            i += 1
            continue
        quote = value[i] if value[i] in "\"'" else None
        i += 1 if quote else 0
        word = []
        while True:
            if i >= n:
                if quote:
                    return None  # unbalanced quote
                break
            c = value[i]
            if quote and c == quote:
                i += 1
                if i < n and not value[i].isspace():
                    return None  # a closing quote must end the word
                break
            if not quote and c.isspace():
                break
            if not quote and c in "\"'":
                return None  # a quote inside a word
            if c == "\\":
                if i + 1 >= n:
                    return None
                e = value[i + 1]
                if e in _SYSTEMD_ESCAPES:
                    word.append(_SYSTEMD_ESCAPES[e])
                    i += 2
                    continue
                width = {"x": 2, "u": 4, "U": 8}.get(e)
                digits = value[i + 2:i + 2 + width] if width else value[i + 1:i + 4]
                base = 16 if width else 8
                if len(digits) != (width or 3) or not all(d in "0123456789abcdefABCDEF"[:base] for d in digits):
                    return None
                word.append(chr(int(digits, base)))
                i += 2 + width if width else 4
                continue
            word.append(c)
            i += 1
        words.append("".join(word))
    return words
