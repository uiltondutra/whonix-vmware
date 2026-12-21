#!/usr/bin/env python3
"""Convert Whonix VirtualBox OVA images into VMware Workstation VMs.

EXPERIMENTAL. Whonix does not support VMware; see
https://www.whonix.org/wiki/VMware and the README. The code is in the
whonix_vmware package next to this file.

Usage:
  ./convert-whonix.py Whonix-LXQt-*.ova
  ./convert-whonix.py Whonix-LXQt-*.ova --force --desktop-integration
  ./convert-whonix.py Whonix-CLI-*.ova -o ~/vmware
"""

import sys

from whonix_vmware.cli import main

if __name__ == "__main__":
    sys.exit(main())
