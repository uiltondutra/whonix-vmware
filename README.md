# whonix-vmware

Convert the official [Whonix](https://www.whonix.org/wiki/About) VirtualBox images into virtual machines for **VMware Workstation** on Linux.

> **Note:** This is an experimental, independent project, not affiliated with Whonix. Whonix supports VirtualBox and KVM; its [VMware page](https://www.whonix.org/wiki/VMware) describes VMware as community-supported and not recommended. Before relying on a converted VM, run the [isolation check](#5-check-the-isolation-yourself).

## What is Whonix, in short?

Whonix is a privacy-focused operating system that sends all its internet traffic through [Tor](https://www.torproject.org/). It runs as **two** virtual machines that work together:

- **[Whonix-Gateway](https://www.whonix.org/wiki/Whonix-Gateway)** connects to the internet and runs Tor. You don't use it for anything else.
- **[Whonix-Workstation](https://www.whonix.org/wiki/Whonix-Workstation)** is where you browse and work. It has no direct internet connection: everything goes through the Gateway, and so through Tor.

Each Whonix download (`.ova` file) contains both machines.

## What this tool does

Whonix publishes its images for VirtualBox. VMware's own import tool rejects them, because each file holds two machines in a VirtualBox-specific format (tested with ovftool 9.1). `convert-whonix.py` converts them for VMware Workstation on Linux. It:

1. Checks the image's signature and checksums.
2. Checks that the Gateway and Workstation are connected the way Whonix needs, and that the Gateway is a Tor client only.
3. Converts both disks and creates a ready-to-open VMware machine (`.vmx`) for each.
4. Applies the hardening settings from the [Whonix VMware page](https://www.whonix.org/wiki/VMware).

A second script, `check-isolation.py`, then checks that the converted Workstation reaches the internet only through the Gateway ([step 5](#5-check-the-isolation-yourself)).

[Security implications](#security-implications) explains the checks, and [What the tool changes](#what-the-tool-changes) lists the settings. The original `.ova` files are never modified.

## What you need

- A **Linux** computer (64-bit Intel or AMD). The tool does not run on Windows or macOS.
- **VMware Workstation Pro**, installed and started at least once. Since November 2024 it is [free for commercial, educational and personal use](https://blogs.vmware.com/cloud-foundation/2024/11/11/vmware-fusion-and-workstation-are-now-free-for-all-users/).
- **Python 3.11 or newer**, plus a few standard tools. On Debian or Ubuntu:

  ```bash
  sudo apt install python3 qemu-utils e2fsprogs fdisk gpg git tcpdump
  ```

  On Fedora:

  ```bash
  sudo dnf install python3 qemu-img e2fsprogs util-linux gnupg2 git tcpdump
  ```

- Free disk space: about 12 GB while converting, including a temporary private copy of the image. With `--force`, the old VMs are kept until the new ones are ready, so you need their space on top. While the isolation check runs, its test VM takes about 1.5 GB more.

## Step by step

### 1. Download Whonix from the official website

The tool needs **three files, all in the same folder** (for example `~/Downloads`):

| File | What it is | Where to get it |
|---|---|---|
| `Whonix-LXQt-18.2.4.3.Intel_AMD64.ova` | The Whonix image | [Whonix for VirtualBox](https://www.whonix.org/wiki/VirtualBox) page, **Whonix LXQt** |
| `Whonix-LXQt-18.2.4.3.Intel_AMD64.ova.asc` | Its signature | The same page, next to the image |
| `derivative.asc` | Whonix's signing key | [whonix.org/keys/derivative.asc](https://www.whonix.org/keys/derivative.asc); if your browser shows it as text, save it as `derivative.asc` |

The version number in the names changes with each Whonix release. Only Intel/AMD64 images exist; there is no ARM or Apple Silicon version yet.

When you're done, the folder should contain:

```
~/Downloads/
├── Whonix-LXQt-18.2.4.3.Intel_AMD64.ova
├── Whonix-LXQt-18.2.4.3.Intel_AMD64.ova.asc
└── derivative.asc
```

The tool checks the signature against Whonix's key, whose fingerprint is built into it, so you don't have to check the key yourself. If a file is missing, it says which one. If a check fails, it stops with "Do not use this file": delete the file and download it again.

### 2. Get this tool

```bash
git clone https://github.com/uiltondutra/whonix-vmware.git
```

```bash
cd whonix-vmware
```

Keep the folder together: `convert-whonix.py` and `check-isolation.py` run the code in `whonix_vmware/`, and use the scripts in `vm-scripts/`, which are copied into the Workstation.

### 3. Convert the image

Pass the path of the `.ova`:

```bash
./convert-whonix.py ~/Downloads/Whonix-LXQt-18.2.4.3.Intel_AMD64.ova
```

This takes a minute or two. The machines are created in VMware Workstation's folder for VMs, the one set under **Edit → Preferences → Workspace → Default location for virtual machines** (`~/vmware` unless you changed it). The tool prints the folder it uses:

```
~/vmware/Whonix-LXQt-18.2.4.3/
├── Whonix-Gateway-LXQt/Whonix-Gateway-LXQt.vmx
└── Whonix-Workstation-LXQt/Whonix-Workstation-LXQt.vmx
```

To put them somewhere else, add `-o /path/to/folder`.

### 4. Start Whonix in VMware

1. In VMware Workstation, choose **File → Open** and open the Gateway's `.vmx` file. Do the same for the Workstation's `.vmx` file.
2. **Start the Gateway first** and wait until it has connected to Tor.
3. Then start the Workstation.

The daily account is `user` and logs in automatically, without a password. In the LXQt version, administrative tasks (installing software, `sudo`) are done in a separate **sysmaint** session, which you choose in the boot menu. See [Default Passwords](https://www.whonix.org/wiki/Default_Passwords) and [Sysmaint](https://www.whonix.org/wiki/Sysmaint).

From here on, Whonix works as described in the [official documentation](https://www.whonix.org/wiki/Documentation). Keep it updated as that documentation explains.

### 5. Check the isolation yourself

```bash
./check-isolation.py
```

It finds the converted VMs in VMware's folder for VMs. If you have converted several Whonix versions, or used `-o`, pass the folder to check, for example `./check-isolation.py ~/vmware/Whonix-LXQt-18.2.4.3`.

The script checks that the Workstation can reach the internet only through the Gateway. It:

1. Checks the network adapters in the `.vmx` files.
2. Proves that its capture would see a leak. It starts a throwaway test VM that sends three test probes, first on NAT, then on bridged. It builds that VM in VMware's folder for VMs from Debian's official [cloud image](https://cloud.debian.org/images/cloud/), a 400 MB download each time, checked against Debian's checksums, and deletes it once this step is over.
3. Starts the Gateway and the Workstation, and asks you to run `whonix-vmware-isolation-probes check` in the Workstation. That checks Tor, and that the Workstation's addresses and routes are Whonix's own.
4. Asks you to shut down the Gateway from its own menu (VMware can't do it cleanly without VMware Tools), waits two quiet minutes, and asks you to run `whonix-vmware-isolation-probes probes` in the Workstation, while it watches every network interface of your computer.

It needs `sudo` for the capture, and ends with one of:

- **PASSED:** no probe from the Workstation got out. If your network has no IPv6, it says so: then nothing can leave over IPv6 now, so run the check again if your network gets IPv6.
- **NOT ISOLATED:** probes got out. Stop using the Workstation and [open an issue](https://github.com/uiltondutra/whonix-vmware/issues).
- **INCONCLUSIVE:** probe packets also appeared when nothing should send them. Stop whatever sends them, such as another VM, and run it again.
- **NOT FULLY PROVEN:** no probe got out, but the capture never saw one kind of probe from the test VM either, so it says nothing about that kind.

Run it again after restoring a snapshot, changing a VM's network settings, updating VMware or changing your computer's network. The [isolation guide](docs/isolation-check.md) explains each step, and how to do it by hand.

## Optional: desktop integration (experimental)

This adds automatic screen resizing to the LXQt Workstation. **Host–guest copy and paste does not work** in Whonix 18's Wayland session; it's a known `open-vm-tools` limitation ([issue #792](https://github.com/vmware/open-vm-tools/issues/792)). Convert with:

```bash
./convert-whonix.py --desktop-integration ~/Downloads/Whonix-LXQt-18.2.4.3.Intel_AMD64.ova
```

Then:

1. Start the Gateway.
2. Start the Workstation and choose the **sysmaint** session in its boot menu.
3. Open a terminal and run:

   ```bash
   sudo whonix-vmware-desktop-setup
   ```

4. Reboot the Workstation into the normal session.

The setup installs VMware's guest tools (open-vm-tools) over Tor and keeps only screen resizing, the power button (shut down or restart from VMware, with no power scripts) and the clipboard part, which does nothing in this session. Whonix's VMware page advises against VMware Tools because they can leak information to the host, so everything else is disabled: reporting the hostname, addresses, system, programs or disks, clock sync, host-run commands and shared folders. It is built to fail safely:

- Before installing, it blocks the tools from starting. If the setup is interrupted, they stay disabled until you run it again.
- Each time the tools start, they check that only the allowed parts are present and the restricted settings are in place. Otherwise they refuse to start until you run the setup again.
- `whonix-vmware-desktop-setup --check` shows the state at any time.

The setup is for the Workstation only; the Gateway never gets it. It is [`vm-scripts/whonix-vmware-desktop-setup`](vm-scripts/whonix-vmware-desktop-setup), copied into the VM unchanged, so you can read what it does before you run it.

It also turns on [Whonix's dynamic resolution](https://www.whonix.org/wiki/Resize), which Whonix disables by default to reduce screen-size fingerprinting. To turn it off again, run `sudo configure-dynamic-resolution` in the sysmaint session.

### Set the default resolution and scaling

In the sysmaint session, after the setup above (`1.25` means 125% scaling):

```bash
sudo whonix-vmware-desktop-setup --set-display 1920x1080 1.25
```

Reboot into the normal session to apply it. The resolution is a fallback: resizing the VMware window still changes it, unless you turn off dynamic resolution and VMware's automatic guest resizing. Settings saved with `configure-dynamic-resolution` or in Whonix's `50_user.conf` take precedence.

To check the scale, run `wlr-randr` in the normal session and look at the `Scale:` line. If it shows `1.000000`, apply it with `whonix-vmware-desktop-setup --apply-scale 1.25`, and please report it. [Whonix resolution settings](https://www.whonix.org/wiki/Resize) · [labwc scaling](https://labwc.github.io/hidpi-scaling.html)

## Security implications

Using Whonix in VMware is not the same as using it in VirtualBox or KVM.

**Limits to be aware of:**

- **No official support.** The Whonix developers don't test VMware, so bugs that affect your anonymity could go unnoticed.
- **VMware is closed source.** Like any virtualization software it can see everything your VMs do, but unlike VirtualBox and KVM its code can't be checked by the public.
- **Your computer must be trustworthy.** Whonix protects against leaks inside the VMs, not against malware on the computer they run on.

**What the tool does about it:**

- **Checks the signature.** It proves the `.ova` comes from Whonix ([step 1](#1-download-whonix-from-the-official-website)); the checksums inside the `.ova` only catch damaged files. Don't turn this check off.
- **Enforces Whonix's network design.** Images whose machines are connected any other way, for example a Workstation with its own internet connection, are refused.
- **Keeps the Workstation on a private network.** Each Gateway and Workstation pair gets its own VMware LAN segment: a virtual switch with no connection to your computer's network or to other pairs. This is the real isolation, and [step 5](#5-check-the-isolation-yourself) is how you confirm it. (Whonix's VMware page uses a custom VMware network instead; a LAN segment does the same job without host network settings that could be misconfigured.)
- **Checks the Workstation's addresses.** It must have fixed addresses on the internal network, with the Gateway as its only next hop and no DHCP, so a misattached adapter would usually reach nothing. [Details](docs/how-the-checks-work.md#the-workstations-network-settings).
- **Checks the Gateway is a Tor client only.** Not a relay, exit or bridge, and with a firewall that accepts no incoming connections. The tool reads known settings on the disk, so it catches a changed image but can't prove what a running Tor finally uses. [Details](docs/how-the-checks-work.md#the-gateway-is-a-tor-client-only).
- **Protects the clock.** Whonix keeps its own time to resist [time-based attacks](https://www.whonix.org/wiki/Time_Attacks), so VMware's clock sync is off. The VM clock is set to UTC, which Tor needs.

## What the tool changes

| Setting | Value | Why |
|---|---|---|
| Gateway network card 1 | VMware NAT | Internet access for Tor. |
| Gateway card 2 and Workstation card | A private LAN segment for this pair only | Isolated internal network, as in VirtualBox. |
| VMware's list of LAN segments | Adds the pair's segment as "Whonix *folder name*" in `~/.vmware/preferences` | So VMware's settings window shows it. If VMware is open, reopen it to see the name. |
| Gateway address inside the VM | Moved to VMware's NAT network (for example `192.168.223.15`), different for each converted pair | VirtualBox's address doesn't work on VMware. If you change VMware's NAT settings later, convert again. |
| Clock sync with the host | Off | Whonix keeps its own time; see [Security implications](#security-implications). |
| VM clock | UTC | Required by Tor; VMware doesn't set it by default. |
| Clipboard, drag-and-drop, shared folders | Off (clipboard optional on the Workstation) | Prevents data leaking between host and VM. |
| USB, sound, printer, floppy, CD/DVD, 3D acceleration | Removed or off | Hardening list from the Whonix VMware page. |
| VMware Tools install prompts and power scripts | Off | Whonix advises against VMware Tools. |
| systemcheck's "VMware is unsupported" warning | Skipped in both VMs, by `/etc/systemcheck.d/40_whonix-vmware.conf` | The warning is true, but repeats on every start; every other check still runs. Delete the file in the sysmaint session to see it again. |
| CPU, disk size, boot type | Copied from the Whonix image | Same as in VirtualBox. |
| Memory | Workstation: 3 GB; Gateway: copied from the Whonix image | With 2 GB, Proton Mail crashed in the Workstation; 3 GB has been tested to work. Change it with `--workstation-memory`. |

Outside the VM folders, the tool changes only that list in VMware's preferences. Inside the VMs, it changes the Gateway's address, adds the systemcheck file to both VMs, and adds `/usr/local/bin/whonix-vmware-isolation-probes` to the Workstation for the [isolation check](#5-check-the-isolation-yourself). With `--desktop-integration`, the Workstation also gets the desktop setup command.

## All options

Run `./convert-whonix.py --help` for the full list. The ones you're most likely to need:

| Option | What it does |
|---|---|
| `-o FOLDER` | Where to create the VMs (default: VMware Workstation's folder for VMs). |
| `--force` | Replace VMs that were already converted, for example after a new Whonix release. The new VMs are built first; the old ones are only replaced once that has worked. This deletes the old VMs and everything saved inside them. It refuses while the VMs are open in VMware. |
| `--desktop-integration` | Experimental screen resizing for the LXQt Workstation. See [desktop integration](#optional-desktop-integration-experimental). |
| `--workstation-memory MIB` | The Workstation's memory in MiB (default: 3072, which is 3 GB). It must be at least 1024 and a multiple of 4. |
| `--hw-version N` | VMware virtual hardware version. The default, 21, needs Workstation 17.5 or newer. |

Advanced options:

| Option | What it does |
|---|---|
| `--gateway-address A/P --gateway-router R` | Give the Gateway a specific address, if the automatic choice would clash with other VMs. Refused if another converted Gateway in the same output folder already uses it. |
| `--signing-key FILE` | Where the Whonix signing key is, if it isn't `derivative.asc` next to the `.ova`. |
| `--skip-signature-check` | Don't check the signature. Not recommended: only if you verified the file yourself. |
| `--keep-guest-network` | Don't edit the Gateway's address. Tor won't connect until you fix it yourself. |

## What has been tested

- Whonix LXQt 18.2.4.3 with VMware Workstation 26.5 on Linux, including the signature check of the real image.
- The converted LXQt Gateway boots on VMware NAT, connects to Tor and keeps a UTC clock.
- With `--desktop-integration`, screen resizing works in the Workstation; host–guest copy and paste does not.
- VMware's settings window shows each converted pair's LAN segment by name.
- Both official Gateways pass the client-only check, and both official Workstations pass the network check.
- The [isolation check](docs/isolation-check.md), run live with `./check-isolation.py` through all four steps on the converted LXQt pair: IPv4 and DNS passed on NAT and bridged. IPv6 couldn't be proven there, since that network has no IPv6.
- An automated test suite, on Python 3.11 to 3.14.

[How the checks work](docs/how-the-checks-work.md#how-the-tool-is-tested) lists what hasn't been tested yet, what the automated tests cover, and how to run them.

## Official Whonix documentation

- [About Whonix](https://www.whonix.org/wiki/About)
- [Download](https://www.whonix.org/wiki/Download) and [Whonix for VirtualBox](https://www.whonix.org/wiki/VirtualBox)
- [Verify the images using Linux](https://www.whonix.org/wiki/Verify_the_images_using_Linux) and [Whonix Signing Key](https://www.whonix.org/wiki/Main/Project_Signing_Key)
- [Whonix on VMware](https://www.whonix.org/wiki/VMware) (community page)
- [Whonix-Gateway](https://www.whonix.org/wiki/Whonix-Gateway) and [Whonix-Workstation](https://www.whonix.org/wiki/Whonix-Workstation)
- [Sysmaint](https://www.whonix.org/wiki/Sysmaint) and [Default Passwords](https://www.whonix.org/wiki/Default_Passwords)
- [Time Attacks](https://www.whonix.org/wiki/Time_Attacks)
- [Full documentation](https://www.whonix.org/wiki/Documentation)

## License

This tool is released under the [MIT License](LICENSE). Whonix itself is a separate project with its [own licenses](https://www.whonix.org/wiki/Copyright). "Whonix" is a trademark of its owners; this project only uses the name to say what it works with. The Whonix images are not included here: download them from the official website.
