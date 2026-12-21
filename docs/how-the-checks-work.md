# How the checks work

The [README](../README.md) explains how to use the tool. This page explains what its security checks look at, what they can't see, and how the tool itself is tested. You don't need it to convert an image.

The checks below run once, at conversion. The tool reads the image and the guest disks offline, without starting the VMs. If a check fails, it stops and nothing is created. The [isolation check](isolation-check.md) is separate: it tests the running VMs afterwards.

## The image's signature

The tool checks the signature in a private keyring that holds only the key file you give it (`derivative.asc` next to the `.ova`). It accepts the image only if:

- the signature is valid;
- it was made with the key whose fingerprint is built into the tool (`916B 8D99 C38E AF5E 8ADC  7A2A 8D66 066A 2EEA CCDA`), not with some other key;
- it names this exact file. A signature that names another file, or no file at all, is refused, so a genuine signature for another Whonix image can't be reused.

The tool reads the image only once: every piece it reads goes both to the signature check and into a private copy in the output folder, and only that copy is converted. So even if something changed the original file after the check, the tool would still convert exactly what was verified. The copy is deleted afterwards.

The checksum list inside the `.ova` (its manifest) is checked too, but it only catches damaged or incomplete files. The signature is what proves the file comes from Whonix.

## The network layout

The tool reads VirtualBox's own record of each network card in the image's description file. It accepts exactly one Gateway connected to the internet (NAT) and to an internal network, and one Workstation connected **only** to that same internal network. Anything else, or an image without that record, is refused instead of being copied into VMware.

## The Gateway is a Tor client only

The tool reads the Gateway's disk and stops if any setting makes Tor a relay, an exit or a bridge, or lets the firewall accept incoming connections. It looks at:

- **Tor's settings files.** The relay, exit and bridge settings it knows (`ORPort`, `ExitRelay`, `ExitPolicy`, `BridgeRelay`, `DirPort` and similar), in the files Tor is set up to read: the files the Tor services name, everything they include, and the settings folders. Includes are followed as Tor reads them, with `*` and `?` in any part of the path, and every file in an included folder. An include the tool can't follow offline (a relative path, or one with `\` or `[`) is refused. Settings written with spaces, tabs or continued lines are found. Symlinks are followed inside the Gateway's disk, one path step at a time as Linux does, never on your computer.
- **How Tor is started.** The options every systemd service gives Tor when starting it, read with systemd's own quoting, comment and variable rules. That includes drop-in files that change one service, a family of services (`tor@.service.d`) or all of them (`service.d`), and services or drop-in folders linked from elsewhere. It also checks that no extra Tor instance is set up.
- **The firewall.** The Gateway firewall's settings must not allow incoming connections.

**Limits.** This is a check of known settings in known places, not Tor's own reading of its configuration. It catches a changed or tampered image, but it can't prove what a running Tor finally uses. When Tor's handling of an unusual line isn't certain, the tool reads it both ways and refuses if either reading is a problem. Someone with administrator access inside the Gateway can still change the settings later.

VMware's NAT also lets no connection in from the internet, and the tool never adds port forwarding.

To take a quick look at a running Gateway's usual Tor settings files later, run this inside it. It should print nothing. It doesn't see everything the converter checks:

```bash
grep -rhiE '^\s*(ORPort|ExitRelay|ExitPolicy|BridgeRelay|DirPort)\b' /etc/tor /etc/torrc.d /usr/local/etc/torrc.d /usr/share/tor
```

## The Workstation's network settings

The Workstation's addresses are fixed on Whonix's internal network (`10.152.152.11/18` and `fd19:c33d:88bc::11/96`), with the Gateway (`10.152.152.10` and `fd19:c33d:88bc::10`) as its only next hop. The tool reads the Workstation's disk and stops unless the network settings are exactly these:

- one complete fixed stanza per address family, with the expected prefix and next hop, in the ifupdown files the system reads, including files included with relative paths or wildcards;
- no commands that run when the network starts;
- no DHCP, no IPv6 autoconfiguration, and no other program that could get an address (such as NetworkManager or systemd-networkd);
- IPv6 router advertisements off, as systemd finally applies its sysctl settings.

**Why this helps, and its limits.** If the Workstation's network adapter were ever attached to NAT or bridged by mistake, DHCP would put it straight on the internet, while fixed internal addresses usually lead nowhere. It fails, for example, if something on that network answers at the Gateway's address, such as another Whonix Gateway. So this is an extra safeguard: the LAN segment is the real isolation, and the [isolation check](isolation-check.md) is how you confirm it. Someone with administrator access inside the Workstation can still change the settings later.

## The Gateway's address

The tool changes one file in the Gateway, `/etc/network/interfaces.d/30_non-qubes-whonix`, so that its address is on VMware's NAT network. The address is outside VMware's automatic (DHCP) range and not reserved. The tool remembers each Gateway's address in a `whonix-vmware.json` file in the output folder, so a second converted pair in the same folder gets a different address (`.15`, then `.16`, and so on), and converting the same version again keeps its address. It can't see VMs it didn't create, or conversions in a different output folder.

## How the tool is tested

What has been tried on a real system is listed in the README, under [What has been tested](../README.md#what-has-been-tested).

The automated test suite (196 tests, run on Python 3.11 to 3.14) covers:

- the signature check: wrong key, changed file, a signature for another file or for no file, and the file being swapped after the check;
- the client-only Gateway check: relay, exit and bridge settings written with spaces, tabs or continued lines; included and symlinked files, includes with wildcards in folder names or matching folders; files named by Tor's services; Tor's start options with systemd quoting, comments inside continued lines, variables and indirect starts; drop-ins that apply to every service; services and drop-in folders linked from elsewhere; extra Tor instances; an open firewall;
- the Workstation network check: DHCP, incomplete stanzas, other prefixes and routes, interface commands, included files with relative paths, wildcards and continued lines, other network managers, IPv6 router advertisements as systemd applies them;
- the network layout and manifest checks;
- the Gateway address change, per-Gateway addresses and two conversions into one folder;
- safe and interruptible replacement with `--force`;
- naming the LAN segment in VMware's preferences;
- the desktop-integration script's safety check, and the settings files it writes;
- the isolation check: the adapter check, recognising probe packets in the capture, the verdict, the Workstation's route and Tor checks, and building the test VM.

Not tested yet:

- Two parts of `./check-isolation.py` added after its live run: the "no IPv6 way out" result (its rule, applied to that run's results on the same network, gives PASSED) and deleting the test VM after step 2.
- Using your own test VM with `--test-vm`, and the isolation check by hand.
- The Gateway and Workstation checks against the settings a running Tor and a running Workstation actually use: they read the disks offline.
- Python versions older than 3.11.

### Running the tests

From the project folder:

```bash
python3 -m unittest discover -s tests -v
```

The code is also checked with [ruff](https://docs.astral.sh/ruff/), which reads its settings from `pyproject.toml`:

```bash
ruff check .
```

### Where the code is

| Path | What it is |
|---|---|
| `convert-whonix.py` | The converter: the command you run. |
| `check-isolation.py` | The [isolation check](isolation-check.md), automated; the code is in `whonix_vmware/isolation.py`, and the test VM it builds in `whonix_vmware/testvm.py`. |
| `whonix_vmware/` | The converter, one module per step. Each security check is in its own file: `signature.py` (the image's signature), `ovf.py` (network layout and checksums), `gateway.py` (Tor client only), `workstation.py` (network only through the Gateway). `guestfs.py` reads the VM disks without mounting them. |
| `vm-scripts/whonix-vmware-desktop-setup` | The optional desktop setup command, copied into the Workstation. |
| `vm-scripts/whonix-vmware-isolation-probes` | The Workstation's half of the isolation check, copied into every Workstation. |
| `docs/` | This page and the [isolation check](isolation-check.md). |
| `tests/` | The automated tests, one file per module, with shared test data in `helpers.py`. |
