"""The Gateway check: a Tor client only.

Whonix-Gateway must not be a relay, exit or bridge, and its firewall must
accept no incoming connections. The official images are set up that way;
the converter checks it on the disk before converting, and stops if
anything says otherwise. It reads the configuration Tor loads (following
%include and the files Tor's services name), the options every service
gives Tor, and the Gateway firewall's settings. These are known settings in
known places, not Tor's own reading of its configuration."""

from __future__ import annotations

import itertools
import re
import shutil
from pathlib import Path, PurePosixPath

from .common import ConversionError, run
from .guestfs import (
    debugfs_quote,
    guest_file_kind,
    guest_files,
    guest_glob,
    guest_real_path,
    list_guest_dir,
    read_guest_file,
)
from .syntax import systemd_lines, systemd_words, tor_lines

TOR_CONFIG_ROOTS = ("/etc/tor/torrc", "/usr/share/tor/tor-service-defaults-torrc",
                    # the source of the file Whonix generates at boot and includes
                    "/usr/share/tor/tor-service-defaults-torrc.anondist.base")


TOR_CONFIG_DIRS = ("/etc/torrc.d", "/usr/local/etc/torrc.d")


UNIT_DIRS = ("/usr/lib/systemd/system", "/usr/local/lib/systemd/system", "/etc/systemd/system",
             "/etc/systemd/system.attached", "/etc/systemd/system.control")


TOR_INSTANCES = "/etc/tor/instances"  # Debian starts one more Tor per folder here


FIREWALL_DEFAULTS = "/etc/whonix_firewall.d/30_whonix_gateway_default.conf"


FIREWALL_DIRS = ("/etc/whonix_firewall.d", "/usr/local/etc/whonix_firewall.d")


# Tor options (lower case) that make it serve others, and the values that
# keep them off.
_RELAY_OFF = {"orport": {"0"}, "dirport": {"0"}, "extorport": {"0"}, "exitrelay": {"0"},
              "bridgerelay": {"0"}, "ipv6exit": {"0"}}


_RELAY_ALWAYS = {"servertransportplugin", "servertransportlistenaddr", "servertransportoptions"}


def _relay_problem(key: str, value: str) -> bool:
    key = key.lstrip("+/").lower()
    if key in _RELAY_OFF:
        return value.split()[0] not in _RELAY_OFF[key] if value.split() else False
    if key == "exitpolicy":
        return "accept" in value.lower()
    return key in _RELAY_ALWAYS


def tor_relay_problems(files: dict[str, str]) -> list[str]:
    """Lines of Tor configuration files ({path: text}) that would make Tor a
    relay, exit or bridge. Keys and values may be separated by any
    whitespace, and lines may continue with a backslash."""
    problems = []
    for path, text in files.items():
        for line in tor_lines(text):
            if line.startswith("%"):
                continue
            key, *value = line.split(None, 1)
            if _relay_problem(key, value[0] if value else ""):
                problems.append(f"{path}: {line}")
    return problems


_EXEC_KEYS = ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecCondition")


def _mentions_tor_program(arg: str) -> bool:
    """Whether an argument (possibly a whole shell command, as in sh -c)
    names the tor program: the word tor, or a path to bin/tor or sbin/tor."""
    return any(w == "tor" or re.search(r"/s?bin/tor$", w) for w in re.split(r"[\s;&|()`'\"]+", arg))


def tor_units(files: dict[str, str]) -> tuple[list[str], list[str]]:
    """From systemd units ({path: text}): the configuration files their
    commands tell Tor to read (-f, --torrc-file, --defaults-torrc), and
    the problems: relay options on Tor's command line, and anything that
    can't be checked offline (variables or specifiers in a Tor command,
    Tor started through another program, syntax this parser doesn't
    understand). Template units (tor@.service) name no files: they only
    run for extra instances, which are refused."""
    paths, problems = [], []
    for path, text in files.items():
        # Only a template unit file itself runs just for extra instances; its
        # drop-ins (tor@.service.d) also apply to tor@default.
        template = "@." in PurePosixPath(path).name and path.endswith(".service")
        for line in systemd_lines(text):
            key, sep, value = line.partition("=")
            if not sep or key.strip() not in _EXEC_KEYS:
                continue
            at = f"{path}: {line}"
            words = systemd_words(value.strip())
            if words is None:
                if "tor" in value.lower():
                    problems.append(f"{at} (command syntax that can't be checked)")
                continue
            if not words:
                continue
            exe = words[0]
            prefix = exe[:len(exe) - len(exe.lstrip("-@:+!"))]
            exe, args = exe[len(prefix):], words[1:]
            if "@" in prefix:
                args = args[1:]  # the next word only becomes argv[0]
            if PurePosixPath(exe).name != "tor":
                if any(_mentions_tor_program(w) for w in args):
                    problems.append(f"{at} (starts Tor through another program, which can't be checked)")
                continue
            plain = [w.replace("$$", "").replace("%%", "") for w in args]
            if ":" not in prefix and any("$" in w for w in plain):
                problems.append(f"{at} (variables can add any option to Tor, which can't be checked)")
            if not template and any("%" in w for w in plain):
                problems.append(f"{at} (specifiers can't be resolved offline)")
            if any(opt.startswith("-") and _relay_problem(opt.lstrip("-"), val)
                   for opt, val in itertools.pairwise([*args, ""])):
                problems.append(at)
            if template:
                continue
            for opt, val in itertools.pairwise(args):
                if opt in ("-f", "--torrc-file", "--defaults-torrc") and val not in paths:
                    paths.append(val)
    return paths, problems


_FIREWALL_INCOMING = {"GATEWAY_ALLOW_INCOMING_OR_PORT", "GATEWAY_ALLOW_INCOMING_DIR_PORT",
                      "GATEWAY_ALLOW_INCOMING_SSH", "GATEWAY_ALLOW_INCOMING_FLASHPROXY"}


def firewall_problems(files: dict[str, str]) -> list[str]:
    """Lines of Whonix firewall settings ({path: text}) that open the
    Gateway to incoming connections from the internet side."""
    problems = []
    for path, text in files.items():
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            m = re.match(r"^(?:export\s+)?(\w+)\+?=(.*)$", line)
            if not m:
                continue
            name, value = m.group(1), m.group(2).strip().strip("'\"").strip()
            if ((name in _FIREWALL_INCOMING and value not in ("0", ""))
                    or (name == "EXTERNAL_OPEN_PORTS" and value)
                    or (name == "EXTERNAL_OPEN_ALL" and value not in ("false", "0", ""))):
                problems.append(f"{path}: {line}")
    return problems


def _unit_file(rel: str) -> bool:
    """Whether a path inside a unit folder is a service or one of its
    drop-ins: name.service.d, prefix drop-ins (tor@.service.d,
    foo-.service.d) and service.d, which applies to every service."""
    return rel.endswith(".service") or (rel.endswith(".conf")
                                        and (".service.d/" in rel or rel.startswith("service.d/")))


_UNIT_SUBDIRS = (".service.d", ".wants", ".requires", ".upholds")


def _unit_subdir(rel: str) -> bool:
    """Whether a folder inside a unit folder is one systemd reads services from."""
    return rel.endswith(_UNIT_SUBDIRS) or rel == "service.d"


def _linked_units(img: str, guest: str, rel: str, work: Path, units: dict[str, str],
                  problems: list[str], at: str = "", depth: int = 0) -> None:
    """Read a symlinked service, drop-in or folder of them the way systemd
    does: following the link inside the guest, wherever it leads. Found
    files are reported at the path systemd reads them from (at)."""
    at = at or guest
    real = guest_real_path(img, guest)
    kind = guest_file_kind(img, real) if real else "broken link"
    if kind == "file":
        units[at] = read_guest_file(img, guest, work)
    elif kind == "dir" and depth < 3:
        for name, sub in sorted((list_guest_dir(img, real) or {}).items()):
            sub_rel = f"{rel}/{name}"
            if _unit_file(sub_rel) or (sub != "file" and _unit_subdir(sub_rel)):
                _linked_units(img, f"{real}/{name}", sub_rel, work, units, problems, f"{at}/{name}", depth + 1)
    elif kind == "dir":
        problems.append(f"{at} links to folders too deeply nested to check")
    elif kind not in (None, "broken link") and real != "/dev/null":  # /dev/null masks a unit
        problems.append(f"{at} links to a {kind}, which cannot be checked")


def _guest_units(img: str, work: Path, problems: list[str]) -> dict[str, str]:
    """Every service unit and drop-in in the guest's unit folders, with
    symlinked ones (and symlinked folders of them) followed inside the guest."""
    units: dict[str, str] = {}
    for folder in UNIT_DIRS:
        kind = guest_file_kind(img, folder)
        if kind is None:
            continue
        if kind != "dir":
            problems.append(f"{folder} is a {kind}, so the services in it cannot be checked")
            continue
        dest = work / "units"
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir()
        run(["debugfs", "-R", f"rdump {debugfs_quote(folder)} {debugfs_quote(dest)}", img])
        root = dest / PurePosixPath(folder).name
        if not root.is_dir():
            raise ConversionError(f"cannot read {folder} from the guest")
        for local in sorted(root.rglob("*")):  # never follows the host-side copies of guest links
            rel = local.relative_to(root).as_posix()
            guest = f"{folder}/{rel}"
            if local.is_symlink():
                if _unit_file(rel) or _unit_subdir(rel):
                    _linked_units(img, guest, rel, work, units, problems)
            elif _unit_file(rel) and local.is_file():
                units[guest] = local.read_text(errors="replace")
        shutil.rmtree(dest, ignore_errors=True)
    return units


def gateway_client_problems(img: str, work: Path) -> list[str]:
    """Everything on the Gateway's disk that would make it more than a Tor
    client. Missing configuration counts too: it cannot be checked."""
    problems: list[str] = []
    if guest_file_kind(img, TOR_CONFIG_ROOTS[0], follow=True) != "file":
        return [f"no Tor configuration ({TOR_CONFIG_ROOTS[0]}): not a Whonix-Gateway image"]
    if guest_file_kind(img, FIREWALL_DEFAULTS, follow=True) != "file":
        return [f"no Whonix firewall settings ({FIREWALL_DEFAULTS}): not a Whonix-Gateway image"]

    if list_guest_dir(img, TOR_INSTANCES):
        problems.append(f"{TOR_INSTANCES} sets up extra Tor instances, which Whonix does not use")

    # Every service that runs tor, whatever it is called, and the
    # configuration files it names.
    units = _guest_units(img, work, problems)
    unit_paths, unit_problems = tor_units(units)
    problems += unit_problems
    named = []
    for target in unit_paths:
        if any(c in target for c in "%$"):
            problems.append(f"Tor is started with {target}, which cannot be resolved offline")
        elif (kind := guest_file_kind(img, target, follow=True)) != "file":
            problems.append(f"Tor is started with {target}, which is {'missing' if kind is None else 'a ' + kind}"
                            " on the disk and cannot be checked")
        else:
            named.append(target)

    # Tor configuration: the files Tor starts from, everything they include,
    # and every *.conf in the include folders.
    queue = [f for f in TOR_CONFIG_ROOTS if guest_file_kind(img, f, follow=True) == "file"] + named
    for folder in TOR_CONFIG_DIRS:
        queue += guest_files(img, folder, "*.conf", problems)
    tor: dict[str, str] = {}
    while queue:
        path = queue.pop(0)
        if path in tor:
            continue
        tor[path] = read_guest_file(img, path, work)
        for line in tor_lines(tor[path]):
            m = re.match(r"^%include\s+(\S+)", line)
            if not m:
                continue
            target = m.group(1)
            # Tor's wildcards are * and ?, in any part of the path; a
            # backslash escapes them. Escapes, [ and relative paths (which
            # depend on where Tor runs) are not read here.
            if not target.startswith("/") or any(c in target for c in "\\["):
                problems.append(f"%include {target} (in {path}) cannot be checked offline")
                continue
            # Each match that is a folder includes the files directly in it. A
            # missing target is generated at boot (from a .base file above) or
            # absent; Tor reads nothing from it here.
            for match in guest_glob(img, target) if any(c in target for c in "*?") else [target]:
                kind = guest_file_kind(img, match, follow=True)
                if kind == "dir":
                    queue += guest_files(img, guest_real_path(img, match), "*", problems)
                elif kind == "file":
                    queue.append(match)
                elif kind is not None:
                    problems.append(f"{match} (included by {path}) is a {kind}, which cannot be checked")
    problems += tor_relay_problems(tor)

    firewall = {}
    for folder in FIREWALL_DIRS:
        for path in guest_files(img, folder, "*.conf", problems):
            firewall[path] = read_guest_file(img, path, work)
    problems += firewall_problems(firewall)
    return problems
