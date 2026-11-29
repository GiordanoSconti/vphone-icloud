#!/usr/bin/env python3
"""Read-only AMS probe: store account getters (ams_*), AMS cookies, device GUID.
Values are never printed: strings -> length + 8-hex FNV fingerprint (for
equality checks across devices), cookie names with digits masked, counts.

  ams_probe.py --host 192.168.0.216:27042 --spawn com.apple.
