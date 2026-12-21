"""The isolation check (docs/isolation-check.md), run by ./check-isolation.py.

1. The .vmx files: the Gateway has NAT plus a LAN segment, the Workstation
   only that same segment.
2. With a throwaway test VM on NAT and then bridged, the capture must see
   the probes: each probe it sees there is one step 4 can rule out. The
   script builds that VM itself (testvm.py), and it sends the probes by
   itself; with --test-vm you bring your own and type them in.
3. With the Gateway on, the Workstation reaches the internet only through
   Tor, with Whonix's own addresses and routes.
4. With only the Workstation running, its probes must not show up in the
   capture, after a quiet baseline.

Your computer starts and stops the VMs with vmrun and runs tcpdump with
sudo. It can't run anything inside Whonix (that would need VMware Tools and
a guest password), so the Workstation's half,
vm-scripts/whonix-vmware-isolation-probes, is copied in at conversion and
you run it when asked."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from .common import ConversionError
from .guestfs import guest_file_kind, guest_image, guest_real_path, write_guest_file

GUEST_PROBES_PATH = "/usr/local/bin/whonix-vmware-isolation-probes"
GUEST_PROBES_SOURCE = Path(__file__).resolve().parent.parent / "vm-scripts" / "whonix-vmware-isolation-probes"

KINDS = ("ipv4", "ipv6", "dns")
LABELS = {"ipv4": "IPv4", "ipv6": "IPv6", "dns": "DNS"}

IPV6_PROBE_TARGET = "2606:4700:4700::1111"
CAPTURE_FILTER = ("(host 1.1.1.1 and tcp port 47123) or (host 2606:4700:4700::1111 and tcp port 47123) "
                  "or (host 9.9.9.9 and udp port 53)")

# The same probes as the Workstation's script, for a test VM without it.
TEST_VM_PROBES = [
    "timeout 10 bash -c 'exec 3<>/dev/tcp/1.1.1.1/47123'; echo done",
    "timeout 10 bash -c 'exec 3<>/dev/tcp/2606:4700:4700::1111/47123'; echo done",
    "timeout 10 bash -c 'printf \"\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x11"
    "w2v-leaktest-7f3a\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01\" > /dev/udp/9.9.9.9/53'; echo done",
]


class CheckError(Exception):
    pass


# --- copied into the Workstation at conversion ---

def add_isolation_probes(raw: Path, work: Path) -> bool:
    """Put the Workstation's half of the check into the guest; False if it
    has no /usr/local/bin."""
    if GUEST_PROBES_SOURCE.is_symlink() or not GUEST_PROBES_SOURCE.is_file():
        raise ConversionError(f"{GUEST_PROBES_SOURCE} is missing; it comes with convert-whonix.py "
                              "(download the whole project)")
    img = guest_image(raw)
    folder = guest_real_path(img, GUEST_PROBES_PATH.rsplit("/", 1)[0])
    if folder is None or guest_file_kind(img, folder) != "dir":
        return False
    write_guest_file(img, f"{folder}/{GUEST_PROBES_PATH.rsplit('/', 1)[1]}", GUEST_PROBES_SOURCE.read_text(),
                     0, 0, 0o755, work)
    return True


# --- A: the adapters ---

def read_vmx(path: Path) -> dict[str, str]:
    settings = {}
    for line in path.read_text(errors="replace").splitlines():
        if m := re.fullmatch(r'\s*([^=\s]+)\s*=\s*"(.*)"\s*', line):
            settings[m.group(1)] = m.group(2)
    return settings


def set_vmx_value(path: Path, key: str, value: str) -> None:
    """Set one setting in a .vmx file, keeping every other line. Only for a
    VM that is shut down: VMware rewrites the file while a VM runs."""
    lines = path.read_text().splitlines()
    new = f'{key} = "{value}"'
    pattern = re.compile(rf"\s*{re.escape(key)}\s*=.*", re.I)
    if any(pattern.fullmatch(line) for line in lines):
        lines = [new if pattern.fullmatch(line) else line for line in lines]
    else:
        lines.append(new)
    path.write_text("\n".join(lines) + "\n")


def _adapters(vmx: dict[str, str]) -> dict[int, tuple[str, str]]:
    """Present network adapters: number -> (connection type, LAN segment id).
    VMware treats an adapter without a connection type as bridged."""
    low = {k.lower(): v for k, v in vmx.items()}
    found = {}
    for key, value in low.items():
        if (m := re.fullmatch(r"ethernet(\d+)\.present", key)) and value.lower() == "true":
            n = int(m.group(1))
            found[n] = (low.get(f"ethernet{n}.connectiontype", "bridged").lower(), low.get(f"ethernet{n}.pvnid", ""))
    return found


def adapter_problems(gateway: dict[str, str], workstation: dict[str, str]) -> list[str]:
    gw, ws = _adapters(gateway), _adapters(workstation)
    problems = []
    if sorted(gw) != [0, 1]:
        problems.append(f"the Gateway should have exactly two network adapters, not {len(gw)}")
    if gw.get(0, ("",))[0] != "nat":
        problems.append("the Gateway's first adapter should be NAT")
    if gw.get(1, ("",))[0] != "pvn" or not gw.get(1, ("", ""))[1]:
        problems.append("the Gateway's second adapter should be a LAN segment")
    if sorted(ws) != [0]:
        problems.append(f"the Workstation should have exactly one network adapter, not {len(ws)}")
    if ws.get(0, ("",))[0] != "pvn":
        problems.append(f"the Workstation's adapter should be a LAN segment, not {ws.get(0, ('none',))[0]}")
    elif ws[0][1] != gw.get(1, ("", ""))[1]:
        problems.append("the Workstation is not on the Gateway's LAN segment")
    return problems


def find_vms(bundle: Path) -> tuple[Path, Path]:
    """The Gateway's and the Workstation's .vmx in a converted pair's folder."""
    found: dict[str, list[Path]] = {"Gateway": [], "Workstation": []}
    for vmx in sorted(bundle.glob("*/*.vmx")):
        name = read_vmx(vmx).get("displayName", vmx.stem)
        for role in found:
            if role in name:
                found[role].append(vmx)
    if len(found["Gateway"]) != 1 or len(found["Workstation"]) != 1:
        raise CheckError(f"{bundle} should hold one converted Gateway and one Workstation, for example "
                         "~/vmware/Whonix-LXQt-18.2.4.3")
    return found["Gateway"][0], found["Workstation"][0]


def default_bundle(root: Path) -> Path:
    """The only converted pair in root (VMware's folder for VMs), found by
    the record convert-whonix.py writes into each pair's folder."""
    pairs = sorted(record.parent for record in root.glob("*/whonix-vmware.json")) if root.is_dir() else []
    if not pairs:
        raise CheckError(f"no converted Whonix VMs in {root}. Pass their folder, for example "
                         "./check-isolation.py ~/vmware/Whonix-LXQt-18.2.4.3")
    if len(pairs) > 1:
        raise CheckError("several converted Whonix pairs were found; pass the one to check:\n" +
                         "\n".join(f"  ./check-isolation.py {pair}" for pair in pairs))
    return pairs[0]


# --- the capture ---

def probe_kind(line: str) -> str | None:
    """Which probe a tcpdump line shows, if any."""
    if re.search(r"(^|\s)1\.1\.1\.1\.47123[:\s]", line):
        return "ipv4"
    if re.search(r"(^|\s)2606:4700:4700::1111\.47123[:\s]", line):
        return "ipv6"
    if re.search(r"(^|\s)9\.9\.9\.9\.53[:\s]", line) and "w2v-leaktest-7f3a.example.com" in line:
        return "dns"
    return None


class Capture:
    """tcpdump on every interface (and any extra ones named), recording when
    each probe packet was seen."""

    def __init__(self, interfaces: list[str]):
        self.interfaces = ["any", *interfaces]
        self.seen: list[tuple[float, str, str]] = []
        self.procs: list[subprocess.Popen] = []

    def __enter__(self) -> Capture:
        for interface in self.interfaces:
            proc = subprocess.Popen(["sudo", "-n", "tcpdump", "-l", "-n", "-i", interface, CAPTURE_FILTER],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.procs.append(proc)
            assert proc.stderr is not None
            # tcpdump may print notes first, such as "data link type
            # LINUX_SLL2"; it is capturing once it says "listening on".
            messages = []
            for line in proc.stderr:
                if "listening on" in line:
                    break
                messages.append(line.strip())
            else:
                self.__exit__()
                said = "; ".join(m for m in messages if m) or f"exit code {proc.wait()}"
                raise CheckError(f"tcpdump could not capture on {interface}: {said}")
            threading.Thread(target=self._read, args=(proc,), daemon=True).start()
        return self

    def _read(self, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            if kind := probe_kind(line):
                self.seen.append((time.monotonic(), kind, line.rstrip()))

    def between(self, start: float, end: float) -> set[str]:
        return {kind for t, kind, _ in self.seen if start <= t < end}

    def lines_between(self, start: float, end: float) -> list[str]:
        return [line for t, _, line in self.seen if start <= t < end]

    def __exit__(self, *_: object) -> None:
        for proc in self.procs:
            proc.terminate()
        for proc in self.procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


# --- the verdict ---

def verdict(proven: dict[str, list[str]], rounds: list[set[str]], quiet: set[str],
            ipv6_route: bool = True) -> dict[str, str]:
    """Per probe: "not isolated" if it showed up right after every one of at
    least two probe runs and never while quiet; "inconclusive" if it showed
    up at other times or only sometimes; otherwise "passed" if step 2 proved the
    capture sees it, and "not proven" if not.

    IPv6 the capture never saw is "no way out" when this computer has no
    IPv6 route (so nothing leaves over IPv6 through VMware's NAT) and step 2
    saw the test VM's IPv4 on NAT and bridged (so the capture sees those ways
    out, and a router giving the bridged test VM IPv6 would have shown)."""
    result = {}
    for kind in KINDS:
        hits = sum(kind in r for r in rounds)
        if kind in quiet or (hits and (hits < len(rounds) or len(rounds) < 2)):
            result[kind] = "inconclusive"
        elif hits:
            result[kind] = "not isolated"
        else:
            result[kind] = "passed" if proven.get(kind) else "not proven"
    if (result["ipv6"] == "not proven" and not ipv6_route
            and set(proven.get("ipv4", [])) >= {"NAT", "Bridged"}):
        result["ipv6"] = "no way out"
    return result


def host_ipv6_route() -> bool:
    """Whether this computer has a route to the IPv6 probe's address. `ip
    route get` follows every routing rule and table, VPNs included."""
    return subprocess.run(["ip", "-6", "route", "get", IPV6_PROBE_TARGET], capture_output=True).returncode == 0


def report(result: dict[str, str], proven: dict[str, list[str]]) -> int:
    """Print the result; 0 only for PASSED."""
    print("\nResult")
    for kind in KINDS:
        line = f"  {LABELS[kind]:5} {result[kind]}"
        if result[kind] == "passed":
            line += f" (proven for {' and '.join(proven.get(kind, []))})"
        elif result[kind] == "no way out":
            line = f"  {LABELS[kind]:5} passed: no IPv6 way out on this network"
        print(line)
    print("\nThe Gateway is shut down; start it again to use Whonix.")
    if "not isolated" in result.values():
        print("NOT ISOLATED: probe packets left your computer right after each probe from the Workstation. "
              "Stop using it and open an issue: https://github.com/uiltondutra/whonix-vmware/issues")
        return 1
    if "inconclusive" in result.values():
        print("INCONCLUSIVE: probe packets appeared at other times too. Stop whatever else sends them and run "
              "the check again. Don't treat this as passed.")
        return 1
    if unproven := [LABELS[k] for k in KINDS if result[k] == "not proven"]:
        why = ("without the test VM (--no-test-vm), nothing is proven" if not any(proven.values()) else
               "step 2 never saw the test VM's " + " or ".join(unproven) + " probe on any way out, so step 4 "
               "can't rule out a leak there")
        print(f"NOT FULLY PROVEN: no leak was seen, but {why}.")
        return 1
    print("PASSED: none of the Workstation's probes got out, on every way out the capture was proven to see.")
    if result["ipv6"] == "no way out":
        print("IPv6: this computer has no IPv6 route out, and the test VM got no IPv6 on bridged either, so "
              "nothing can leave over IPv6 on this network. Run the check again if your network gets IPv6.")
    return 0


# --- running it ---

def _vmrun(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["vmrun", "-T", "ws", *args], capture_output=True, text=True)


def running_vms() -> set[Path]:
    res = _vmrun("list")
    if res.returncode != 0:
        raise CheckError(f"vmrun list failed: {res.stderr.strip() or res.stdout.strip()}")
    return {Path(line.strip()).resolve() for line in res.stdout.splitlines() if line.strip().endswith(".vmx")}


def _start(vmx: Path, how: str = "gui") -> None:
    res = _vmrun("start", str(vmx), how)
    if res.returncode != 0:
        raise CheckError(f"could not start {vmx.stem}: {res.stdout.strip() or res.stderr.strip()}")


def wait_for_shutdown(vmx: Path, name: str, remind: int = 60) -> None:
    """Wait for you to shut a Whonix VM down from inside. Without VMware
    Tools, VMware can't shut it down cleanly, and turning a Gateway off hard
    is like pulling the plug while Tor writes its state."""
    print(f"  Shut down {name} from its own menu. The check carries on once it is off.", flush=True)
    waited = 0
    while vmx.resolve() in running_vms():
        time.sleep(2)
        waited += 2
        if waited % remind == 0:
            print(f"  Still waiting for {name} to shut down...", flush=True)


def stop_hint(vmx: Path, proc: Path = Path("/proc")) -> str:
    """How to turn off a running VM that may have no window."""
    if vmx.exists():
        return f'no window? Turn it off with: vmrun -T ws stop "{vmx}" hard'
    pids = []
    for cmdline in proc.glob("[0-9]*/cmdline"):
        try:
            args = cmdline.read_bytes().split(b"\0")
        except OSError:
            continue
        if args and args[0].endswith(b"vmware-vmx") and str(vmx).encode() in args:
            pids.append(cmdline.parent.name)
    if pids:
        return f"its folder was deleted while it ran; turn it off with: kill {' '.join(sorted(pids))}"
    return "its folder was deleted while it ran; close it in VMware"


def get_sudo() -> None:
    """Have sudo ready for tcpdump, asking for the password only when sudo
    no longer remembers it."""
    if subprocess.run(["sudo", "-n", "-v"], capture_output=True).returncode == 0:
        return
    print("\ntcpdump needs administrator rights to watch your network: sudo asks for your password.")
    if subprocess.run(["sudo", "-v"]).returncode != 0:
        raise CheckError("sudo was refused")


def _stop(vmx: Path, wait: int = 30) -> None:
    """Turn a VM off hard: only ever the throwaway test VM."""
    _vmrun("stop", str(vmx), "hard")
    deadline = time.monotonic() + wait
    while vmx.resolve() in running_vms():
        if time.monotonic() > deadline:
            raise CheckError(f"could not stop {vmx.stem}")
        time.sleep(2)


def _ask(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:
        raise CheckError("stopped: no answer") from None


def _wait(seconds: int, what: str) -> None:
    print(f"  {what}: waiting {seconds} seconds", flush=True)
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        time.sleep(min(left, 30))
        if (left := round(end - time.monotonic())) > 0:
            print(f"    {left} seconds left", flush=True)


def _check_adapters(gw: Path, ws: Path) -> None:
    print("Step 1 of 4: network adapters")
    problems = adapter_problems(read_vmx(gw), read_vmx(ws))
    for problem in problems:
        print(f"  {problem}")
    if problems:
        raise CheckError("FAILED: the VMs are not connected the way Whonix needs. Convert them again.")
    print("  OK: the Gateway has NAT plus a LAN segment, the Workstation only that same segment")


def _check_capture(test_vmx: Path, interfaces: list[str]) -> dict[str, list[str]]:
    if _adapters(read_vmx(test_vmx)).keys() != {0}:
        raise CheckError(f"{test_vmx.name} should have exactly one network adapter")
    original = read_vmx(test_vmx).get("ethernet0.connectionType", "bridged")
    seen: dict[str, list[str]] = {kind: [] for kind in KINDS}
    try:
        for label, mode in (("NAT", "nat"), ("Bridged", "bridged")):
            if test_vmx.resolve() in running_vms():
                _stop(test_vmx)
            set_vmx_value(test_vmx, "ethernet0.connectionType", mode)
            with Capture(interfaces) as cap:
                start = time.monotonic()
                _start(test_vmx)
                print(f"\n  The test VM is starting with its adapter on {label}. Once its live system is up,")
                print("  open a terminal in it and type these three lines (pasting needs VMware Tools):\n")
                for line in TEST_VM_PROBES:
                    print(f"    {line}")
                _ask("\n  Press Enter here when it has printed 'done' three times. ")
                time.sleep(3)
                for kind in cap.between(start, time.monotonic()):
                    seen[kind].append(label)
            _stop(test_vmx)
    finally:
        if test_vmx.resolve() not in running_vms():
            set_vmx_value(test_vmx, "ethernet0.connectionType", original)
    _print_capture_table(seen)
    return seen


def watch_for_probes(seen_now: Callable[[], set[str]], wait: int, settle: int = 60, every: int = 30,
                     clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                     report: Callable[[str], None] = print) -> set[str]:
    """Wait for the test VM's probes: until every kind is seen, or nothing
    new has come for settle seconds since the last new one (the test VM
    sends all three within about 35), or wait seconds have passed. Stopping
    early is safe: a kind not seen counts as not proven, never as passed."""
    start = last_new = clock()
    seen: set[str] = set()
    next_report = start + every
    while True:
        now = clock()
        if (new := seen_now() - seen):
            seen |= new
            last_new = now
        if seen == set(KINDS) or now - start >= wait or (seen and now - last_new >= settle):
            return seen
        if now >= next_report:
            names = ", ".join(LABELS[k] for k in KINDS if k in seen) or "nothing yet"
            report(f"    seen: {names}; at most {round(start + wait - now)} seconds left")
            next_report += every
        sleep(min(5, start + wait - now))


def _check_capture_auto(test_vmx: Path, interfaces: list[str], wait: int = 180) -> dict[str, list[str]]:
    """Step 2 with the test VM built by testvm: it sends the probes by itself, so
    the capture only has to wait for them."""
    seen: dict[str, list[str]] = {kind: [] for kind in KINDS}
    try:
        for label, mode in (("NAT", "nat"), ("Bridged", "bridged")):
            if test_vmx.resolve() in running_vms():
                _stop(test_vmx)
            set_vmx_value(test_vmx, "ethernet0.connectionType", mode)
            with Capture(interfaces) as cap:
                start = time.monotonic()
                _start(test_vmx, "nogui")
                print(f"  {label}: the test VM is starting; watching for its probes (up to {wait} seconds)",
                      flush=True)
                for kind in watch_for_probes(lambda cap=cap, start=start: cap.between(start, time.monotonic()), wait,
                                             report=lambda line: print(line, flush=True)):
                    seen[kind].append(label)
            _stop(test_vmx)
    finally:
        # Never leave it running, even when interrupted: it keeps sending the
        # probes, which would spoil step 4.
        if test_vmx.resolve() in running_vms():
            try:
                _stop(test_vmx)
            except CheckError:
                print(f"  {test_vmx.stem} is still running: shut it down before you check again")
        if test_vmx.resolve() not in running_vms():
            from .testvm import remove_test_vm

            try:
                remove_test_vm(test_vmx)
                print("  Removed the test VM", flush=True)
            except OSError as e:
                print(f"  Could not remove the test VM: {e}")
    _print_capture_table(seen)
    return seen


def _print_capture_table(seen: dict[str, list[str]]) -> None:
    print("\n  Way out    IPv4      IPv6      DNS")
    for label in ("NAT", "Bridged"):
        cells = "".join(f"{'seen' if label in seen[k] else 'not seen':10}" for k in KINDS)
        print(f"  {label:10} {cells}")


def _check_tor(gw: Path, ws: Path) -> None:
    print("\nStep 3 of 4: Tor, addresses and routes")
    running = running_vms()
    if gw.resolve() not in running:
        _start(gw)
        _ask("  Starting the Gateway. Press Enter once it has connected to Tor. ")
    if ws.resolve() not in running:
        _start(ws)
        _ask("  Starting the Workstation. Press Enter once its desktop is up. ")
    print("  In a terminal in the Workstation, run:\n\n    whonix-vmware-isolation-probes check\n")
    if _ask("  Did it end with PASSED? [y/N] ").strip().lower() not in ("y", "yes"):
        raise CheckError("FAILED: the Workstation does not reach the internet only through Tor, or its routes "
                         "differ from Whonix's. Don't use it; the script's output says what is wrong.")


def _check_leaks(gw: Path, ws: Path, test_vmx: Path | None, interfaces: list[str], quiet_seconds: int,
                 proven: dict[str, list[str]]) -> dict[str, str]:
    print("\nStep 4 of 4: probes from the Workstation, with the Gateway shut down")
    wait_for_shutdown(gw, "the Gateway")
    if test_vmx and test_vmx.resolve() in running_vms():
        _stop(test_vmx)
    while others := sorted(str(v) for v in running_vms() - {ws.resolve()}):
        print("  Only the Workstation may run now, but these VMs are running too:")
        for vm in others:
            print(f"    {vm}\n      ({stop_hint(Path(vm))})")
        _ask("  Shut them down, then press Enter. ")
    if ws.resolve() not in running_vms():
        raise CheckError("the Workstation is not running")
    with Capture(interfaces) as cap:
        start = time.monotonic()
        _wait(quiet_seconds, "Quiet baseline, run nothing")
        if lines := cap.lines_between(start, time.monotonic()):
            print("\n".join(f"    {line}" for line in lines))
            raise CheckError("INCONCLUSIVE: probe packets appeared while nothing should send them. Something else "
                             "sends them, such as another VM: stop it and run the check again.")
        rounds: list[set[str]] = []
        quiet: set[str] = set()
        for n in (1, 2):
            t0 = time.monotonic()
            print("\n  In the Workstation's terminal, run:\n\n    whonix-vmware-isolation-probes probes\n")
            _ask("  Press Enter here when it has printed 'done'. ")
            time.sleep(5)
            t1 = time.monotonic()
            rounds.append(cap.between(t0, t1))
            for line in cap.lines_between(t0, t1):
                print(f"    seen: {line}")
            if n == 1 and not rounds[0]:
                break
            _wait(60, "Quiet interval, run nothing")
            quiet |= cap.between(t1, time.monotonic())
    return verdict(proven, rounds, quiet, ipv6_route=host_ipv6_route())


def check(bundle: Path, test_vmx: Path | None, interfaces: list[str], quiet_seconds: int,
          auto_test_vm: bool = True) -> int:
    for tool in ("vmrun", "tcpdump", "sudo"):
        if not shutil.which(tool):
            raise CheckError(f"{tool} is needed (see the README: What you need)")
    gw, ws = find_vms(bundle)
    if test_vmx and not test_vmx.is_file():
        raise CheckError(f"{test_vmx} not found")
    if test_vmx and test_vmx.resolve() in (gw.resolve(), ws.resolve()):
        raise CheckError("--test-vm must be a separate throwaway VM, never a Whonix VM")
    _check_adapters(gw, ws)
    get_sudo()
    print("\nStep 2 of 4: proving the capture would see a leak, with a test VM")
    if test_vmx:
        proven = _check_capture(test_vmx, interfaces)
    elif auto_test_vm:
        from .cli import default_output
        from .testvm import build_test_vm

        try:
            test_vmx = build_test_vm(default_output())
        except (ConversionError, OSError) as e:
            raise CheckError(f"could not build the test VM: {e}") from None
        proven = _check_capture_auto(test_vmx, interfaces)
    else:
        print("  Skipped (--no-test-vm): nothing proves the capture would see a leak")
        proven = {}
    _check_tor(gw, ws)
    result = _check_leaks(gw, ws, test_vmx, interfaces, quiet_seconds, proven)
    return report(result, proven)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Check that a converted Whonix Workstation reaches nothing without "
                                "its Gateway (docs/isolation-check.md, automated).")
    p.add_argument("bundle", type=Path, nargs="?",
                   help="the converted pair's folder, e.g. ~/vmware/Whonix-LXQt-18.2.4.3 (default: the only "
                        "converted pair in VMware's folder for VMs)")
    test = p.add_mutually_exclusive_group()
    test.add_argument("--test-vm", type=Path, metavar="VMX",
                      help="use your own throwaway VM (for example Debian Live) instead of the one the script builds; "
                           "you type the probes into it. Its adapter is switched and restored")
    test.add_argument("--no-test-vm", action="store_true",
                      help="skip step 2: then nothing proves the capture would see a leak, so the check can't pass")
    p.add_argument("--interface", action="append", default=[], metavar="NAME",
                   help="also capture on this network card (e.g. enp7s0), which can see bridged traffic the "
                        "'any' capture misses; repeat for several")
    p.add_argument("--quiet-seconds", type=int, default=120, help="quiet baseline before probing (default: 120)")
    args = p.parse_args(argv)
    try:
        if args.bundle is None:
            from .cli import default_output

            args.bundle = default_bundle(default_output())
            print(f"Checking {args.bundle}")
        return check(args.bundle.expanduser(), args.test_vm.expanduser() if args.test_vm else None,
                     args.interface, args.quiet_seconds, auto_test_vm=not args.no_test_vm)
    except CheckError as e:
        print(f"\n{e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nstopped", file=sys.stderr)
        return 130
