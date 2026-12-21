#!/usr/bin/env python3
"""Check that a converted Whonix Workstation reaches nothing without its
Gateway: docs/isolation-check.md, automated.

Usage:
  ./check-isolation.py
  ./check-isolation.py ~/vmware/Whonix-LXQt-18.2.4.3
"""

import sys

from whonix_vmware.isolation import main

if __name__ == "__main__":
    sys.exit(main())
