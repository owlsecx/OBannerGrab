#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
#  Tool      : OBannerGrab — Service Banner & Version Probe
#  Category  : ORecon
#  Purpose   : Multi-threaded banner grabbing with active service probing,
#              TLS certificate checks, CVE hints, port-range parsing,
#              CIDR target expansion, a window and a command line,
#              reports and comparison of two scans
#  Developer : khaled.s.haddad
#  Website   : owlsec.org
#  Version   : 2.0.0
#  Year      : 2026
# ╠══════════════════════════════════════════════════════════════════════════╣
#  Requires  : Python 3.9+  ·  stdlib only (tkinter for the window)
#  Platform  : Debian/Linux, macOS, Windows
#  AUTHORISED SECURITY TESTING USE ONLY
# ╚══════════════════════════════════════════════════════════════════════════╝

from .entry_point import main
