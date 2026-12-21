# Check the isolation yourself

This is step 5 of the [README](../README.md#5-check-the-isolation-yourself). `./check-isolation.py` runs every check on this page for you, as the README shows. This page explains what the checks do, and how to run them by hand.

The four steps are the script's, in its order: the network adapters, proving that the capture would see a leak, Tor and the Workstation's network, and whether the Workstation can send three test probes directly while the Gateway is off. By hand you need `tcpdump` on your computer and, for step 2, a throwaway test VM. The script builds its own test VM, which sends the probes by itself; with `--test-vm` you can use your own instead and type the probes into it. In the Workstation, `whonix-vmware-isolation-probes` sends the same probes as below. [When to repeat](#when-to-repeat) is at the end. Whonix documents further [leak tests](https://www.whonix.org/wiki/Dev/Leak_Tests).

Why not just run `curl` in the Workstation with the Gateway off? Whonix sends `curl` through Tor on purpose. With the Gateway off, `curl` fails because Tor is gone, even if a direct route exists. So steps 2 and 4 bypass Whonix's Tor wrappers. And because a failed connection alone proves nothing either, the verdict comes from watching every network interface of your computer while the Workstation tries to get out. Before that, a throwaway test VM proves that the watching actually sees traffic from a VM on each way out.

## 1. Check the network adapters

Shut down both VMs. On your computer, run (change the folder to where the converter put your VMs):

```bash
grep -H -E '^ethernet[0-9]+\.(present|connectionType|pvnID) ' ~/vmware/Whonix-LXQt-18.2.4.3/*/*.vmx
```

You must see:

- Gateway: `ethernet0` with `connectionType = "nat"`, and `ethernet1` with `connectionType = "pvn"` and a `pvnID`.
- Workstation: only `ethernet0`, with `connectionType = "pvn"` and the **same** `pvnID` as the Gateway's `ethernet1`.

Also open each VM's **Settings** in VMware and check that no other network adapter has been added.

## 2. Prove the capture would see a leak

### The probes and the capture

Steps 2 and 4 use these three **probes**. Each one tries to reach a public server directly: IPv4, IPv6, and a DNS lookup. They don't go through Whonix's Tor wrappers. They are also easy to recognise: the two connections use port 47123, which nothing else normally uses, and the lookup asks for the made-up name `w2v-leaktest-7f3a.example.com`:

```bash
timeout 10 bash -c 'exec 3<>/dev/tcp/1.1.1.1/47123'; echo done
```

```bash
timeout 10 bash -c 'exec 3<>/dev/tcp/2606:4700:4700::1111/47123'; echo done
```

```bash
timeout 10 bash -c 'printf "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x11w2v-leaktest-7f3a\x07example\x03com\x00\x00\x01\x00\x01" > /dev/udp/9.9.9.9/53'; echo done
```

And this **capture** watches all of your computer's network interfaces at once (wired, Wi-Fi, VPN and VMware's), so a leak can't slip out through an interface you didn't think of:

```bash
sudo tcpdump -ni any '(host 1.1.1.1 and tcp port 47123) or (host 2606:4700:4700::1111 and tcp port 47123) or (host 9.9.9.9 and udp port 53)'
```

The filter matches the probes' destinations and ports. VMware's NAT doesn't change those, but it does replace the VM's own address and network card with your computer's, so the capture can't tell which VM or program sent a packet. That's why a packet only counts when it is clearly one of **these** probes, sent while nothing else is running them:

- **IPv4 or IPv6:** a packet to `1.1.1.1.47123` or `2606:4700:4700::1111.47123`.
- **DNS:** a packet to `9.9.9.9.53` whose line shows `w2v-leaktest-7f3a.example.com`. Other lookups to `9.9.9.9` (for example from your own computer, if it uses that DNS server) are not probes: ignore them.

### Run the probes from a test VM

An empty capture only means something if the capture would have seen a leak. A Whonix Workstation that leaks would leave through one of VMware's network types, NAT or bridged, so check that the capture sees a normal VM on each:

1. Download a Linux live image from its official website, for example [Debian Live](https://www.debian.org/CD/live/), and verify it as that website explains.
2. In VMware, create a new VM from that image (no disk needed) and set its network adapter to **NAT**.
3. Start the capture above on your computer, boot the test VM, open a terminal in it and type the three probes (pasting needs VMware Tools).
4. Write down which of the three appeared in the capture (IPv4, IPv6, DNS), as described above.
5. Shut down the test VM, set its adapter to **Bridged**, and repeat steps 3 and 4. If your computer has several network cards (for example Ethernet and Wi-Fi), repeat for each: VMware's Virtual Network Editor shows which card the bridge uses.
6. If the bridged probes don't appear in the `any` capture, also try a capture directly on that network card, which can see more (replace `enp7s0` with the card's name from `ip link`):

   ```bash
   sudo tcpdump -ni enp7s0 '(host 1.1.1.1 and tcp port 47123) or (host 2606:4700:4700::1111 and tcp port 47123) or (host 9.9.9.9 and udp port 53)'
   ```

   Then use that capture, alongside the `any` capture, in step 4.

The result is a small table, for example:

| Way out | IPv4 | IPv6 | DNS |
|---|---|---|---|
| NAT | seen | not seen | seen |
| Bridged (Ethernet) | seen | seen | seen |

Every "seen" is a check you can trust in step 4. Every "not seen" is a blind spot: step 4 can't tell you anything about it. That's common for IPv6 over VMware's NAT, or on networks without IPv6.

**Shut down the test VM** when you're done. It sends the same probes, so it must not be running during step 4. Keep it if you like, but repeat this step after updating VMware and whenever your network setup changes (a new VPN, network card or router).

## 3. Check Tor and the Workstation's network

Start the Gateway, wait for Tor, then start the Workstation. In a Workstation terminal:

```bash
curl --max-time 60 https://check.torproject.org/api/ip
```

It must show `"IsTor":true`.

Then, in the Workstation, check its addresses and routes:

```bash
ip -4 route
```

```bash
ip -6 addr show scope global
```

```bash
ip -6 route
```

Compare them with what Whonix sets up:

- `ip -4 route`: only `default via 10.152.152.10 dev eth0` and the internal network itself, `10.152.128.0/18 dev eth0 … src 10.152.152.11`.
- `ip -6 addr show scope global`: only `inet6 fd19:c33d:88bc::11/96` on `eth0`. Linux lists this internal address as "global", but it isn't an internet address.
- `ip -6 route`: only `fd19:c33d:88bc::/96 dev eth0`, `fe80::/64 dev eth0` (the link-local network every interface has) and `default via fd19:c33d:88bc::10 dev eth0`.

Anything else, such as another address, another default route, or a route through another device, means the Workstation's network was changed. Don't continue; find out why first.

## 4. Check that nothing gets out without the Gateway

1. **Shut down the Gateway and the test VM from step 2,** and any other VM. Leave only the Workstation running.
2. Start the same capture(s) as in step 2 on your computer.
3. **Wait two minutes without running any probe.** The capture must show no probe packets (see what counts as one, in step 2). If it shows any, something else is sending them, such as a VM still running: find and stop it, then restart the capture and wait again. Don't continue until you have two quiet minutes.
4. In the Workstation, run the three probes (or `whonix-vmware-isolation-probes probes`), one at a time, watching the capture after each. They should fail or time out, but that's only a hint; the capture is the test.
5. Read the result:
   - **A probe packet appears right after you run that probe in the Workstation:** wait for another quiet interval, then repeat the probe. If the packets appear again right after the repeated probe, and not during the quiet interval, the Workstation is **not isolated**. Stop using it and [open an issue](https://github.com/uiltondutra/whonix-vmware/issues).
   - **You can't tell whether the packets came from the Workstation** (for example, they also show up during a quiet interval): start again at item 2, after shutting down whatever else might send them. If you still can't tell, the result is **inconclusive**: don't treat it as passed.
   - **Nothing appears:** the Workstation passed for every "seen" in your table from step 2.
   - **For every "not seen" in your table from step 2,** the result is **inconclusive**, not passed. For example, if IPv6 was never seen, this check says nothing about IPv6. The address check in step 3 and the adapter check in step 1 still apply. If only IPv6 was never seen, and IPv4 was seen on every way out: check whether your computer has an IPv6 route out with `ip -6 route get 2606:4700:4700::1111`. If it answers "Network is unreachable", nothing can leave over IPv6 on this network, so IPv6 passes for now; run the check again if your network gets IPv6.
   - **Probe packets appear at other times** (not right after a Workstation probe): the quiet baseline was broken. Start again at item 2.

## When to repeat

After a VMware update or a host network change, repeat **step 2 before step 4**. After restoring a snapshot or changing a Whonix VM's network settings, repeat **steps 1, 3 and 4**. Reuse the results of step 2 only if VMware and the host network setup are unchanged.
