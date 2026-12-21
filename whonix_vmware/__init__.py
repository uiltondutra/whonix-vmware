"""Convert Whonix VirtualBox OVA images into VMware Workstation VMs.

EXPERIMENTAL. Whonix does not support VMware; see
https://www.whonix.org/wiki/VMware and the README. Run it with
./convert-whonix.py; the modules, in the order a conversion uses them:

  signature    the OVA's OpenPGP signature
  ovf          the VMs, their network layout and the manifest
  guestfs      reading the guest disks offline (debugfs)
  syntax       readers for Tor, systemd and ifupdown/sysctl files
  gateway      check: the Gateway is a Tor client only
  workstation  check: the Workstation reaches only the Gateway
  guestnet     the Gateway's address on VMware NAT
  systemcheck  hiding Whonix's VMware-unsupported warning
  desktop      optional screen resizing
  vmx          the VMware machine files
  prefs        naming the LAN segment in VMware's preferences
  isolation    the isolation check, ./check-isolation.py
  testvm       the throwaway test VM it builds for step 2
  convert      one whole conversion
  cli          the command line
"""
